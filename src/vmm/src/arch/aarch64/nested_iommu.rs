// Copyright © 2026 Cloud Hypervisor Contributors
// SPDX-License-Identifier: Apache-2.0

//! ARM SMMUv3 nested translation over VFIO cdev and IOMMUFD.

use std::io;
use std::os::fd::AsRawFd;
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};

use iommufd_bindings::iommufd::{
    iommu_hw_info_arm_smmuv3, iommu_hwpt_arm_smmuv3,
    iommu_veventq_flag_IOMMU_VEVENTQ_FLAG_LOST_EVENTS, iommu_viommu_arm_smmuv3_invalidate,
    iommufd_hw_capabilities_IOMMU_HW_CAP_PCI_ATS_NOT_SUPPORTED,
    iommufd_hw_capabilities_IOMMU_HW_CAP_PCI_PASID_EXEC,
    iommufd_hw_capabilities_IOMMU_HW_CAP_PCI_PASID_PRIV,
};
use iommufd_ioctls::{
    AttachHwpt, IommufdHwInfoData, IommufdHwptData, IommufdInvalidateData, IommufdVDevice,
    IommufdVEvent, IommufdVEventData, IommufdVEventQ, IommufdVIommu,
};
use vfio_ioctls::{VfioDevice, VfioIommufd};
use vmm_sys_util::epoll::{ControlOperation, Epoll, EpollEvent, EventSet};
use vmm_sys_util::eventfd::{EFD_NONBLOCK, EventFd};

use super::layout::{MMIO32_MEM_START, SPI_START};
use super::smmuv3::{EventRecord, SMMU_V3_MMIO_SIZE, Smmuv3, Smmuv3Interrupts};
use crate::logger::{error, warn};
use crate::vstate::vm::KvmVm;

const VEVENTQ_DEPTH: u32 = 64;
// Below the PCI windows and the GIC's per-vCPU redistributor space.
const SMMU_MMIO_BASE: u64 = MMIO32_MEM_START - (64 << 20);

#[derive(Debug, thiserror::Error, displaydoc::Display)]
pub enum Error {
    /// I/O while configuring the virtual SMMU: {0}
    Io(#[from] io::Error),
    /// Failed to create fault forwarder eventfd: {0}
    CreateEventFd(io::Error),
    /// Failed to spawn fault forwarder thread: {0}
    SpawnFaultForwarder(io::Error),
    /// IOMMUFD ioctl: {0}
    Iommufd(#[from] iommufd_ioctls::IommufdError),
    /// Virtual SMMU: {0}
    Smmu(Box<super::smmuv3::Error>),
    /// Could not allocate virtual SMMU resources: {0}
    Allocation(#[from] vm_allocator::Error),
    /// Could not register virtual SMMU interrupts: {0}
    RegisterIrq(#[from] vmm_sys_util::errno::Error),
    /// Could not register virtual SMMU MMIO: {0}
    RegisterMmio(#[from] crate::vstate::bus::BusError),
    /// Nested SMMUv3 needs a VFIO cdev with ATS and PASID
    DeviceCapabilities,
}

pub(super) enum TableEntry {
    Smmuv3Ste([u64; 8]),
}

pub(super) enum Invalidation {
    Smmuv3Cmd([u64; 2]),
}

#[derive(Clone)]
pub(super) struct HwInfo {
    pub idr: [u32; 6],
    pub ats_supported: bool,
}

pub(super) trait PhysicalIommu: Send + Sync {
    fn hw_info(&self) -> Result<HwInfo, Error>;
    fn install_table_entry(&self, stream_id: u32, entry: TableEntry) -> Result<(), Error>;
    fn set_passthrough(&self, stream_id: u32) -> Result<(), Error>;
    fn set_blocking(&self, stream_id: u32) -> Result<(), Error>;
    fn invalidate(&self, invalidation: Invalidation) -> Result<(), Error>;
}

struct Backend {
    endpoint: Mutex<IommufdVDevice>,
    viommu: Arc<IommufdVIommu>,
    info: HwInfo,
    stream_id: u32,
}

impl Backend {
    fn configure(&self, stream_id: u32, abort: bool) -> Result<(), Error> {
        if stream_id == self.stream_id {
            self.endpoint.lock().unwrap().uninstall_s1_hwpt(abort)?;
        }
        Ok(())
    }
}

impl PhysicalIommu for Backend {
    fn hw_info(&self) -> Result<HwInfo, Error> {
        Ok(self.info.clone())
    }

    fn install_table_entry(&self, stream_id: u32, entry: TableEntry) -> Result<(), Error> {
        if stream_id == self.stream_id {
            let TableEntry::Smmuv3Ste(words) = entry;
            // Linux accepts the stage-1 configuration, context pointer, table size,
            // caching attributes, stall-disable and ATS controls in a nested STE.
            let ste = [
                words[0] & 0xf80f_ffff_ffff_ffff,
                words[1] & 0x0000_0000_3800_00ff,
            ];
            self.endpoint
                .lock()
                .unwrap()
                .install_s1_hwpt(&IommufdHwptData::Smmuv3(iommu_hwpt_arm_smmuv3 { ste }))?;
        }
        Ok(())
    }

    fn set_passthrough(&self, stream_id: u32) -> Result<(), Error> {
        self.configure(stream_id, false)
    }

    fn set_blocking(&self, stream_id: u32) -> Result<(), Error> {
        self.configure(stream_id, true)
    }

    fn invalidate(&self, invalidation: Invalidation) -> Result<(), Error> {
        let Invalidation::Smmuv3Cmd(cmd) = invalidation;
        let mut data = IommufdInvalidateData::Smmuv3(iommu_viommu_arm_smmuv3_invalidate { cmd });
        if !self.viommu.invalidate(&mut data)? {
            warn!("SMMUv3 invalidation was not applied by the host");
        }
        Ok(())
    }
}

/// Information placed in the guest's IORT.
#[derive(Clone, Copy, Debug)]
pub(crate) struct FirmwareInfo {
    pub base: u64,
    pub stream_id: u32,
    pub event_gsiv: u32,
    pub gerror_gsiv: u32,
    pub sync_gsiv: u32,
}

/// Keep the bus device and its IOMMUFD fault forwarder alive while VFIO is attached.
pub(crate) struct NestedSmmu {
    _forwarder: FaultForwarder,
    _model: Arc<Mutex<Smmuv3>>,
    pub firmware: FirmwareInfo,
    pub pasid_capability: u16,
}

impl NestedSmmu {
    pub fn new(
        vm: &KvmVm,
        ops: &VfioIommufd,
        device: Arc<VfioDevice>,
        stream_id: u32,
    ) -> Result<Self, Error> {
        let dev_id = device.iommufd_dev_id().ok_or(Error::DeviceCapabilities)?;
        let viommu = Arc::new(IommufdVIommu::new(Arc::clone(ops.ioas()), dev_id, false)?);
        let mut data = IommufdHwInfoData::Smmuv3(iommu_hw_info_arm_smmuv3::default());
        let info = viommu.iommufd().device_hw_info(dev_id, &mut data)?;
        if info.out_max_pasid_log2 == 0
            || info.out_capabilities
                & u64::from(iommufd_hw_capabilities_IOMMU_HW_CAP_PCI_ATS_NOT_SUPPORTED)
                != 0
        {
            return Err(Error::DeviceCapabilities);
        }
        let IommufdHwInfoData::Smmuv3(info_regs) = data;
        let exec = info.out_capabilities
            & u64::from(iommufd_hw_capabilities_IOMMU_HW_CAP_PCI_PASID_EXEC)
            != 0;
        let privileged = info.out_capabilities
            & u64::from(iommufd_hw_capabilities_IOMMU_HW_CAP_PCI_PASID_PRIV)
            != 0;
        let pasid_capability = (u16::from(info.out_max_pasid_log2) << 8)
            | (u16::from(exec) << 1)
            | (u16::from(privileged) << 2);
        let hardware = HwInfo {
            idr: info_regs.idr,
            ats_supported: true,
        };
        let device: Arc<dyn AttachHwpt> = device;
        let endpoint = IommufdVDevice::new(
            Arc::clone(&viommu),
            Arc::clone(&device),
            dev_id,
            u64::from(stream_id),
        )?;
        viommu.attach_bypass(device.as_ref())?;
        let veventq = viommu.allocate_veventq(VEVENTQ_DEPTH)?;
        let backend = Arc::new(Backend {
            endpoint: Mutex::new(endpoint),
            viommu,
            info: hardware,
            stream_id,
        });
        let base = SMMU_MMIO_BASE;
        let irq = vm.resource_allocator().allocate_gsi_legacy(3)?;
        let interrupts = Smmuv3Interrupts {
            event: EventFd::new(EFD_NONBLOCK)?,
            gerror: EventFd::new(EFD_NONBLOCK)?,
            sync: EventFd::new(EFD_NONBLOCK)?,
        };
        for (fd, gsi) in [&interrupts.event, &interrupts.gerror, &interrupts.sync]
            .into_iter()
            .zip(&irq)
        {
            vm.register_irq(fd, *gsi)?;
        }
        let mut model = Smmuv3::new(vm.guest_memory().clone(), interrupts, backend);
        model
            .initialize()
            .map_err(|error| Error::Smmu(Box::new(error)))?;
        let model = Arc::new(Mutex::new(model));
        let forwarder = FaultForwarder::new(veventq, model.clone())?;
        vm.common
            .mmio_bus
            .insert(model.clone(), base, SMMU_V3_MMIO_SIZE)?;
        Ok(Self {
            _forwarder: forwarder,
            _model: model,
            pasid_capability,
            firmware: FirmwareInfo {
                base,
                stream_id,
                event_gsiv: irq[0] + SPI_START,
                gerror_gsiv: irq[1] + SPI_START,
                sync_gsiv: irq[2] + SPI_START,
            },
        })
    }
}

/// Thread forwarding vEVENTQ records to the emulated SMMUv3.
struct FaultForwarder {
    kill: EventFd,
    handle: Option<JoinHandle<()>>,
}

impl FaultForwarder {
    fn new(mut veventq: IommufdVEventQ, device: Arc<Mutex<Smmuv3>>) -> Result<Self, Error> {
        let kill = EventFd::new(EFD_NONBLOCK).map_err(Error::CreateEventFd)?;
        let kill_reader = kill.try_clone().map_err(Error::CreateEventFd)?;

        let handle = thread::Builder::new()
            .name("smmuv3_veventq".to_string())
            .spawn(move || Self::epoll_event_queue(&mut veventq, &device, &kill_reader))
            .map_err(Error::SpawnFaultForwarder)?;

        Ok(FaultForwarder {
            kill,
            handle: Some(handle),
        })
    }

    fn epoll_event_queue(veventq: &mut IommufdVEventQ, device: &Mutex<Smmuv3>, kill: &EventFd) {
        const VEVENTQ_TOKEN: u64 = 0;
        const KILL_TOKEN: u64 = 1;

        let epoll = match Epoll::new() {
            Ok(epoll) => epoll,
            Err(e) => {
                error!("SMMUv3 vEVENTQ reader failed to create epoll: {e}");
                return;
            }
        };
        for (fd, token) in [
            (veventq.as_raw_fd(), VEVENTQ_TOKEN),
            (kill.as_raw_fd(), KILL_TOKEN),
        ] {
            if let Err(e) = epoll.ctl(
                ControlOperation::Add,
                fd,
                EpollEvent::new(EventSet::IN, token),
            ) {
                error!("SMMUv3 vEVENTQ reader failed to register fd {fd}: {e}");
                return;
            }
        }

        let mut events = [EpollEvent::default(); 2];
        loop {
            let count = match epoll.wait(-1, &mut events) {
                Ok(count) => count,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => {
                    error!("SMMUv3 vEVENTQ reader epoll wait failed: {e}");
                    return;
                }
            };

            for event in events.iter().take(count) {
                match event.data() {
                    KILL_TOKEN => return,
                    VEVENTQ_TOKEN => match veventq.read_events() {
                        Ok(records) => {
                            let mut device = device.lock().unwrap();
                            for record in records {
                                Self::forward_record(&mut device, record);
                            }
                        }
                        Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                        Err(e) => warn!("SMMUv3 vEVENTQ read failed: {e}"),
                    },
                    _ => unreachable!(),
                }
            }
        }
    }

    fn forward_record(device: &mut Smmuv3, record: IommufdVEvent) {
        if record.lost > 0 {
            warn!(
                "SMMUv3 vEVENTQ lost {} events before sequence {}",
                record.lost, record.header.sequence
            );
            device.set_event_overflow();
        }

        match record.data {
            Some(IommufdVEventData::Smmuv3(evt)) => {
                if let Err(e) = device.push_event(&EventRecord(evt.evt)) {
                    warn!("SMMUv3 failed to push a guest event: {e}");
                }
            }
            Some(IommufdVEventData::Tegra241Cmdqv(_)) => {
                warn!("SMMUv3 vEVENTQ yielded an unexpected CMDQV record");
            }
            // Header without a record.
            None => {
                if record.header.flags & iommu_veventq_flag_IOMMU_VEVENTQ_FLAG_LOST_EVENTS == 0 {
                    warn!("SMMUv3 vEVENTQ yielded a header with no record");
                } else {
                    warn!("SMMUv3 vEVENTQ lost events at the tail");
                }
                device.set_event_overflow();
            }
        }
    }
}

impl Drop for FaultForwarder {
    fn drop(&mut self) {
        if let Err(e) = self.kill.write(1) {
            error!("SMMUv3 failed to signal vEVENTQ reader shutdown: {e}");
        }
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}
