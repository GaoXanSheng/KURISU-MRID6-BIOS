//! Configuration read/write engine prioritizing `EFI_HII_CONFIG_ROUTING_PROTOCOL.RouteConfig()`
//! (to trigger vendor driver `ConfigAccess.RouteConfig()` & AMD APCB sync) with UEFI Runtime
//! `GetVariable`/`SetVariable` fallback.

use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec::Vec;
use core::ffi::c_void;
use core::ptr;
use kurisu_setup_core::config_resp::{
    build_config_request, build_config_resp, decode_value_msb_hex,
};
use kurisu_setup_core::hii_pkg::RawGuid;
use kurisu_setup_core::ifr::{FormSet, Question, QuestionKind, ValueSize, VarStore};
use kurisu_setup_core::ui_core::{CommitSummary, ConfigBackend};
use uefi::runtime::{self, VariableAttributes, VariableVendor};
use uefi::{guid, CString16, Guid, Status};

pub const EFI_HII_CONFIG_ROUTING_PROTOCOL_GUID: Guid =
    guid!("587e72d7-cc50-4f79-8209-ca291fc1a10f");

type ExtractConfigFn = unsafe extern "efiapi" fn(
    this: *const EfiHiiConfigRoutingProtocol,
    request: *const u16,
    progress: *mut *const u16,
    results: *mut *mut u16,
) -> Status;

type RouteConfigFn = unsafe extern "efiapi" fn(
    this: *const EfiHiiConfigRoutingProtocol,
    configuration: *const u16,
    progress: *mut *const u16,
) -> Status;

#[repr(C)]
struct EfiHiiConfigRoutingProtocol {
    extract_config: ExtractConfigFn,
    _export_config: *const c_void,
    route_config: RouteConfigFn,
}

#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Debug)]
struct VarKey {
    guid: RawGuid,
    name: String,
}

struct VarBuffer {
    original: Vec<u8>,
    current: Vec<u8>,
    device_path: Vec<u8>,
    attributes: VariableAttributes,
    from_nvram: bool,
    dirty: bool,
}

/// In-memory cache of BIOS Buffer VarStores with dirty tracking and RouteConfig-first commit.
#[derive(Default)]
pub struct ConfigStore {
    buffers: BTreeMap<VarKey, VarBuffer>,
}

impl ConfigStore {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn read_value(&mut self, fs: &FormSet, device_path: &[u8], q: &Question) -> Option<u64> {
        let size = question_value_size(&q.kind)?;
        let vs = fs.find_var_store(q.var_store_id)?;
        let buf = self.ensure_loaded(vs, device_path)?;
        read_le(&buf.current, q.var_offset as usize, size)
    }

    pub fn write_value(
        &mut self,
        fs: &FormSet,
        device_path: &[u8],
        q: &Question,
        value: u64,
    ) -> bool {
        let Some(size) = question_value_size(&q.kind) else {
            return false;
        };
        let Some(vs) = fs.find_var_store(q.var_store_id) else {
            return false;
        };
        let Some(buf) = self.ensure_loaded_mut(vs, device_path) else {
            return false;
        };
        if !write_le(&mut buf.current, q.var_offset as usize, size, value) {
            return false;
        }
        buf.dirty = buf.current != buf.original;
        true
    }

    pub fn is_modified(&self, fs: &FormSet, q: &Question) -> bool {
        let Some(size) = question_value_size(&q.kind) else {
            return false;
        };
        let Some(vs) = fs.find_var_store(q.var_store_id) else {
            return false;
        };
        let key = VarKey {
            guid: vs.guid,
            name: vs.name.clone(),
        };
        let Some(buf) = self.buffers.get(&key) else {
            return false;
        };
        let off = q.var_offset as usize;
        let end = off.saturating_add(size.byte_len());
        if end > buf.current.len() || end > buf.original.len() {
            return false;
        }
        buf.current[off..end] != buf.original[off..end]
    }

    pub fn dirty_store_count(&self) -> usize {
        self.buffers.values().filter(|b| b.dirty).count()
    }

    pub fn discard_all(&mut self) {
        for buf in self.buffers.values_mut() {
            buf.current.copy_from_slice(&buf.original);
            buf.dirty = false;
        }
    }

    /// Commits all dirty VarStores:
    /// 1. First attempts `EFI_HII_CONFIG_ROUTING_PROTOCOL.RouteConfig()` with full DevicePath
    ///    so vendor drivers (`CbsSetupDxeRPL` / `AodDxe` / `AmdPbsSetupDxe` / `SetupUtility`)
    ///    execute their own `ConfigAccess.RouteConfig()` (updating both NVRAM and AMD APCB).
    /// 2. Falls back to `uefi::runtime::set_variable()` if `RouteConfig` is unsupported or fails.
    pub fn commit_all(&mut self) -> CommitSummary {
        let mut summary = CommitSummary::default();

        for (key, buf) in self.buffers.iter_mut() {
            if !buf.dirty {
                continue;
            }

            // Priority 1: HII ConfigRouting::RouteConfig (triggers NVRAM + APCB sync)
            match route_config_buffer(key.guid, &key.name, &buf.device_path, &buf.current) {
                Ok(()) => {
                    buf.original.copy_from_slice(&buf.current);
                    buf.dirty = false;
                    summary.routed += 1;
                    continue;
                }
                Err(route_err) => {
                    summary.last_err = route_err.0 as u64;
                }
            }

            // Priority 2: Direct UEFI Runtime SetVariable fallback
            if buf.from_nvram {
                if let Ok(name16) = CString16::try_from(key.name.as_str()) {
                    let vendor = VariableVendor(raw_to_uefi_guid(key.guid));
                    match runtime::set_variable(&name16, &vendor, buf.attributes, &buf.current) {
                        Ok(()) => {
                            buf.original.copy_from_slice(&buf.current);
                            buf.dirty = false;
                            summary.nvram_fallback += 1;
                            continue;
                        }
                        Err(e) => {
                            summary.last_err = e.status().0 as u64;
                        }
                    }
                }
            }

            summary.failed += 1;
        }

        summary
    }

    fn ensure_loaded(&mut self, vs: &VarStore, device_path: &[u8]) -> Option<&VarBuffer> {
        self.ensure_loaded_mut(vs, device_path).map(|b| &*b)
    }

    fn ensure_loaded_mut(&mut self, vs: &VarStore, device_path: &[u8]) -> Option<&mut VarBuffer> {
        if vs.name.is_empty() {
            return None;
        }
        let key = VarKey {
            guid: vs.guid,
            name: vs.name.clone(),
        };
        if !self.buffers.contains_key(&key) {
            let loaded = load_var_store(vs, device_path)?;
            self.buffers.insert(key.clone(), loaded);
        } else if !device_path.is_empty() {
            if let Some(buf) = self.buffers.get_mut(&key) {
                if buf.device_path.is_empty() {
                    buf.device_path = device_path.to_vec();
                }
            }
        }
        self.buffers.get_mut(&key)
    }
}

fn load_var_store(vs: &VarStore, device_path: &[u8]) -> Option<VarBuffer> {
    let name16 = CString16::try_from(vs.name.as_str()).ok()?;
    let vendor = VariableVendor(raw_to_uefi_guid(vs.guid));

    // Primary read: direct UEFI Runtime GetVariable (fast & preserves original VariableAttributes)
    if let Ok((data, attrs)) = runtime::get_variable_boxed(&name16, &vendor) {
        let mut vec_data = data.into_vec();
        if vec_data.len() < vs.size as usize {
            vec_data.resize(vs.size as usize, 0);
        }
        return Some(VarBuffer {
            original: vec_data.clone(),
            current: vec_data,
            device_path: device_path.to_vec(),
            attributes: attrs,
            from_nvram: true,
            dirty: false,
        });
    }

    // Fallback read: EFI_HII_CONFIG_ROUTING_PROTOCOL::ExtractConfig
    if let Ok(mut vec_data) =
        extract_config_buffer(vs.guid, &vs.name, device_path, vs.size as usize)
    {
        if vec_data.len() < vs.size as usize {
            vec_data.resize(vs.size as usize, 0);
        }
        let attrs = VariableAttributes::NON_VOLATILE
            | VariableAttributes::BOOTSERVICE_ACCESS
            | VariableAttributes::RUNTIME_ACCESS;
        return Some(VarBuffer {
            original: vec_data.clone(),
            current: vec_data,
            device_path: device_path.to_vec(),
            attributes: attrs,
            from_nvram: false,
            dirty: false,
        });
    }

    None
}

fn locate_config_routing() -> Result<*const EfiHiiConfigRoutingProtocol, Status> {
    let st = uefi::table::system_table_raw().ok_or(Status::NOT_READY)?;
    let bs = unsafe { (*st.as_ptr()).boot_services };
    if bs.is_null() {
        return Err(Status::NOT_READY);
    }
    let mut iface: *mut c_void = ptr::null_mut();
    let status = unsafe {
        ((*bs).locate_protocol)(
            &EFI_HII_CONFIG_ROUTING_PROTOCOL_GUID as *const Guid as *const _,
            ptr::null_mut(),
            &mut iface,
        )
    };
    if status != Status::SUCCESS || iface.is_null() {
        return Err(if status == Status::SUCCESS {
            Status::NOT_FOUND
        } else {
            status
        });
    }
    Ok(iface as *const EfiHiiConfigRoutingProtocol)
}

fn extract_config_buffer(
    guid: RawGuid,
    name: &str,
    device_path: &[u8],
    size: usize,
) -> Result<Vec<u8>, Status> {
    let cr = locate_config_routing()?;
    let req_str = build_config_request(guid, name, device_path, 0, size);
    let req16 = CString16::try_from(req_str.as_str()).map_err(|_| Status::INVALID_PARAMETER)?;
    let mut progress: *const u16 = ptr::null();
    let mut results: *mut u16 = ptr::null_mut();
    let st = unsafe {
        ((*cr).extract_config)(
            cr,
            req16.as_ptr() as *const u16,
            &mut progress,
            &mut results,
        )
    };
    if st != Status::SUCCESS || results.is_null() {
        return Err(if st == Status::SUCCESS {
            Status::NOT_FOUND
        } else {
            st
        });
    }
    let mut len = 0usize;
    unsafe {
        while *results.add(len) != 0 && len < 65536 {
            len += 1;
        }
    }
    let slice = unsafe { core::slice::from_raw_parts(results, len) };
    let res_str = String::from_utf16_lossy(slice);
    if let Some(st_raw) = uefi::table::system_table_raw() {
        let bs = unsafe { (*st_raw.as_ptr()).boot_services };
        if !bs.is_null() {
            let _ = unsafe { ((*bs).free_pool)(results as *mut u8) };
        }
    }
    decode_value_msb_hex(&res_str, size).ok_or(Status::NOT_FOUND)
}

fn route_config_buffer(
    guid: RawGuid,
    name: &str,
    device_path: &[u8],
    data: &[u8],
) -> Result<(), Status> {
    let cr = locate_config_routing()?;
    let cfg_str = build_config_resp(guid, name, device_path, 0, data);
    let cfg16 = CString16::try_from(cfg_str.as_str()).map_err(|_| Status::INVALID_PARAMETER)?;
    let mut progress: *const u16 = ptr::null();
    let st = unsafe { ((*cr).route_config)(cr, cfg16.as_ptr() as *const u16, &mut progress) };
    if st == Status::SUCCESS {
        Ok(())
    } else {
        Err(st)
    }
}

fn question_value_size(kind: &QuestionKind) -> Option<ValueSize> {
    match kind {
        QuestionKind::OneOf { size, .. } => Some(*size),
        QuestionKind::CheckBox => Some(ValueSize::U8),
        QuestionKind::Numeric { size, .. } => Some(*size),
        _ => None,
    }
}

fn read_le(buf: &[u8], off: usize, size: ValueSize) -> Option<u64> {
    let len = size.byte_len();
    if off + len > buf.len() {
        return None;
    }
    Some(match size {
        ValueSize::U8 => buf[off] as u64,
        ValueSize::U16 => u16::from_le_bytes([buf[off], buf[off + 1]]) as u64,
        ValueSize::U32 => {
            u32::from_le_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]]) as u64
        }
        ValueSize::U64 => u64::from_le_bytes([
            buf[off],
            buf[off + 1],
            buf[off + 2],
            buf[off + 3],
            buf[off + 4],
            buf[off + 5],
            buf[off + 6],
            buf[off + 7],
        ]),
    })
}

fn write_le(buf: &mut [u8], off: usize, size: ValueSize, val: u64) -> bool {
    let len = size.byte_len();
    if off + len > buf.len() {
        return false;
    }
    match size {
        ValueSize::U8 => buf[off] = val as u8,
        ValueSize::U16 => buf[off..off + 2].copy_from_slice(&(val as u16).to_le_bytes()),
        ValueSize::U32 => buf[off..off + 4].copy_from_slice(&(val as u32).to_le_bytes()),
        ValueSize::U64 => buf[off..off + 8].copy_from_slice(&val.to_le_bytes()),
    }
    true
}

fn raw_to_uefi_guid(r: RawGuid) -> Guid {
    Guid::from_bytes(r.0)
}

impl ConfigBackend for ConfigStore {
    fn read_value(&mut self, fs: &FormSet, device_path: &[u8], q: &Question) -> Option<u64> {
        ConfigStore::read_value(self, fs, device_path, q)
    }

    fn write_value(
        &mut self,
        fs: &FormSet,
        device_path: &[u8],
        q: &Question,
        value: u64,
    ) -> bool {
        ConfigStore::write_value(self, fs, device_path, q, value)
    }

    fn is_modified(&self, fs: &FormSet, q: &Question) -> bool {
        ConfigStore::is_modified(self, fs, q)
    }

    fn dirty_store_count(&self) -> usize {
        ConfigStore::dirty_store_count(self)
    }

    fn discard_all(&mut self) {
        ConfigStore::discard_all(self)
    }

    fn commit_all(&mut self) -> CommitSummary {
        ConfigStore::commit_all(self)
    }
}
