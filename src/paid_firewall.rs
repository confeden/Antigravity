//! Persistent WFP policy for the network identities selected for strict PAID routing.

use std::cell::Cell;
use std::collections::{HashMap, HashSet};
use std::ffi::c_void;
use std::io;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::path::{Path, PathBuf};
use std::ptr::{null, null_mut};
use std::rc::Rc;

use sha2::{Digest, Sha256};
use windows_sys::core::GUID;
use windows_sys::Win32::Foundation::{
    LocalFree, FWP_E_ALREADY_EXISTS, FWP_E_SUBLAYER_NOT_FOUND, HANDLE,
};
use windows_sys::Win32::NetworkManagement::WindowsFilteringPlatform::*;
use windows_sys::Win32::Security::Authorization::{
    ConvertSecurityDescriptorToStringSecurityDescriptorW, ConvertSidToStringSidW,
    ConvertStringSecurityDescriptorToSecurityDescriptorW,
};
use windows_sys::Win32::Security::Isolation::DeriveAppContainerSidFromAppContainerName;
use windows_sys::Win32::Security::{
    FreeSid, GetTokenInformation, TokenUser, DACL_SECURITY_INFORMATION, PSID, TOKEN_QUERY,
    TOKEN_USER,
};
use windows_sys::Win32::System::Rpc::{UuidCreate, RPC_C_AUTHN_WINNT};
use windows_sys::Win32::System::Threading::{
    GetCurrentProcess, OpenProcess, OpenProcessToken, PROCESS_QUERY_LIMITED_INFORMATION,
};

const SUBLAYER: GUID = GUID::from_u128(0xb6a70f2c_6585_47d5_96cd_eae6d3941303);
const LOOPBACK: u32 = u32::from_be_bytes([127, 0, 0, 1]);
// RFC 1918 private IPv4 ranges allowed for corporate MCP / LAN / OpenVPN endpoints.
const PRIVATE_IPV4_SUBNETS: [(u32, u32); 3] = [
    (u32::from_be_bytes([10, 0, 0, 0]), 0xFF00_0000),
    (u32::from_be_bytes([172, 16, 0, 0]), 0xFFF0_0000),
    (u32::from_be_bytes([192, 168, 0, 0]), 0xFFFF_0000),
];
// FWPM_CONDITION_ALE_PACKAGE_FAMILY_NAME from fwpmu.h; not exported in windows-sys 0.61.
const FAMILY_NAME: GUID = GUID::from_u128(0x81bc78fb_f28d_4886_a604_6acc261f261b);
const MAX_GUARD_FILTERS: u32 = 65_536;
// Stock package images and loopback ports are shared across interactive users.
// One persistent filter with a fixed key grants exclusive ownership of the route.
const CHATGPT_OWNER: GUID = GUID::from_u128(0x9b58e482_0d07_4e53_a7f9_cabfc1608274);

struct WfpSession(HANDLE);

impl Drop for WfpSession {
    fn drop(&mut self) {
        unsafe { FwpmEngineClose0(self.0) };
    }
}

struct LocalAllocation(*mut c_void);

impl Drop for LocalAllocation {
    fn drop(&mut self) {
        unsafe { LocalFree(self.0) };
    }
}

fn sddl(descriptor: &str) -> Result<(LocalAllocation, u32), String> {
    let wide: Vec<u16> = descriptor.encode_utf16().chain([0]).collect();
    let mut sd = null_mut();
    let mut size = 0;
    if unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(wide.as_ptr(), 1, &mut sd, &mut size)
    } == 0
    {
        return Err(format!(
            "Дескриптор безопасности PAID: {}",
            io::Error::last_os_error()
        ));
    }
    Ok((LocalAllocation(sd), size))
}

pub(super) fn current_sid() -> Result<String, String> {
    sid_for_handle(unsafe { GetCurrentProcess() })
}

pub(super) fn process_sid(pid: u32) -> Result<String, String> {
    let process = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
    if process.is_null() {
        return Err(io::Error::last_os_error().to_string());
    }
    let process = unsafe { OwnedHandle::from_raw_handle(process) };
    sid_for_handle(process.as_raw_handle())
}

fn sid_for_handle(process: HANDLE) -> Result<String, String> {
    let mut handle = null_mut();
    if unsafe { OpenProcessToken(process, TOKEN_QUERY, &mut handle) } == 0 {
        return Err(io::Error::last_os_error().to_string());
    }
    let token = unsafe { OwnedHandle::from_raw_handle(handle) };
    let mut len = 0;
    unsafe { GetTokenInformation(token.as_raw_handle(), TokenUser, null_mut(), 0, &mut len) };
    if len == 0 {
        return Err(io::Error::last_os_error().to_string());
    }
    let mut data = vec![0usize; (len as usize).div_ceil(std::mem::size_of::<usize>())];
    if unsafe {
        GetTokenInformation(
            token.as_raw_handle(),
            TokenUser,
            data.as_mut_ptr().cast(),
            len,
            &mut len,
        )
    } == 0
    {
        return Err(io::Error::last_os_error().to_string());
    }
    let user = unsafe { &*data.as_ptr().cast::<TOKEN_USER>() };
    let mut value = null_mut();
    if unsafe { ConvertSidToStringSidW(user.User.Sid, &mut value) } == 0 {
        return Err(io::Error::last_os_error().to_string());
    }
    let _free = LocalAllocation(value.cast());
    let mut size = 0;
    while unsafe { *value.add(size) } != 0 {
        size += 1;
    }
    String::from_utf16(unsafe { std::slice::from_raw_parts(value, size) })
        .map_err(|err| err.to_string())
}

fn guard_sublayer(sid: &str) -> GUID {
    let digest = Sha256::digest(format!("AI Unlocker ChatGPT Desktop WFP guard\0{sid}").as_bytes());
    GUID::from_u128(u128::from_be_bytes(digest[..16].try_into().unwrap()))
}

fn guard_filter_key(nonce: u128, index: u32, seal: bool) -> GUID {
    let mut hash = Sha256::new();
    hash.update(nonce.to_be_bytes());
    hash.update(index.to_be_bytes());
    hash.update([u8::from(seal)]);
    GUID::from_u128(u128::from_be_bytes(
        hash.finalize()[..16].try_into().unwrap(),
    ))
}

fn guid_value(key: &GUID) -> u128 {
    ((key.data1 as u128) << 96)
        | ((key.data2 as u128) << 80)
        | ((key.data3 as u128) << 64)
        | u64::from_be_bytes(key.data4) as u128
}

struct GuardGeneration {
    nonce: u128,
    count: Cell<u32>,
    reader_acl: LocalAllocation,
}

fn check(status: u32, operation: &str) -> Result<(), String> {
    if status == 0 {
        Ok(())
    } else {
        Err(format!("Правила PAID (WFP) — {operation}: 0x{status:08X}"))
    }
}

struct Engine {
    session: Rc<WfpSession>,
    sublayer: GUID,
    persistent: bool,
    generation: Option<GuardGeneration>,
}

#[derive(Clone, Copy)]
struct FamilyField {
    key: GUID,
    kind: FWP_DATA_TYPE,
}

impl Engine {
    fn chatgpt_layer(&self, sid: &str, create: bool) -> Result<Self, String> {
        let generation = if create {
            let mut nonce = GUID::default();
            check(unsafe { UuidCreate(&mut nonce) } as u32, "UuidCreate")?;
            // Relay runs unelevated. It needs READ on our individual filters,
            // never policy enumeration, mutation or access to other providers.
            let acl = format!("D:(A;;GA;;;SY)(A;;GA;;;BA)(A;;0x{FWPM_ACTRL_READ:x};;;{sid})");
            Some(GuardGeneration {
                nonce: guid_value(&nonce),
                count: Cell::new(0),
                reader_acl: sddl(&acl)?.0,
            })
        } else {
            None
        };
        Ok(Self {
            session: Rc::clone(&self.session),
            sublayer: guard_sublayer(sid),
            persistent: true,
            generation,
        })
    }

    fn open(sublayer: GUID, persistent: bool) -> Result<Self, String> {
        let mut handle = null_mut();
        // A non-dynamic session owns persistent objects across relay restarts.
        let session = FWPM_SESSION0 {
            flags: if persistent {
                0
            } else {
                FWPM_SESSION_FLAG_DYNAMIC
            },
            txnWaitTimeoutInMSec: 5_000,
            ..Default::default()
        };
        check(
            unsafe { FwpmEngineOpen0(null(), RPC_C_AUTHN_WINNT, null(), &session, &mut handle) },
            "FwpmEngineOpen0",
        )?;
        Ok(Self {
            session: Rc::new(WfpSession(handle)),
            sublayer,
            persistent,
            generation: None,
        })
    }

    fn transaction(&self, work: impl FnOnce() -> Result<(), String>) -> Result<(), String> {
        self.transaction_res(work, |e| e)
    }

    fn transaction_res<E>(
        &self,
        work: impl FnOnce() -> Result<(), E>,
        mut map_err: impl FnMut(String) -> E,
    ) -> Result<(), E> {
        check(
            unsafe { FwpmTransactionBegin0(self.session.0, 0) },
            "FwpmTransactionBegin0",
        )
        .map_err(&mut map_err)?;
        let result = work().and_then(|()| {
            check(
                unsafe { FwpmTransactionCommit0(self.session.0) },
                "FwpmTransactionCommit0",
            )
            .map_err(&mut map_err)
        });
        if result.is_err() {
            // Closing the engine also aborts an outstanding transaction.
            unsafe { FwpmTransactionAbort0(self.session.0) };
        }
        result
    }

    fn clear_filters(&self) -> Result<(), String> {
        let mut enumeration = null_mut();
        check(
            unsafe { FwpmFilterCreateEnumHandle0(self.session.0, null(), &mut enumeration) },
            "FwpmFilterCreateEnumHandle0",
        )?;
        let result = self.owned_filter_keys(enumeration);
        let close = check(
            unsafe { FwpmFilterDestroyEnumHandle0(self.session.0, enumeration) },
            "FwpmFilterDestroyEnumHandle0",
        );
        for key in result? {
            check(
                unsafe { FwpmFilterDeleteByKey0(self.session.0, &key) },
                "FwpmFilterDeleteByKey0",
            )?;
        }
        close
    }

    fn remove_sublayer(&self) -> Result<(), String> {
        self.transaction(|| self.delete_sublayer())
    }

    fn delete_sublayer(&self) -> Result<(), String> {
        let mut layer = null_mut();
        let status = unsafe { FwpmSubLayerGetByKey0(self.session.0, &self.sublayer, &mut layer) };
        if status == FWP_E_SUBLAYER_NOT_FOUND as u32 {
            return Ok(());
        }
        check(status, "FwpmSubLayerGetByKey0")?;
        free(layer);
        self.clear_filters()?;
        check(
            unsafe { FwpmSubLayerDeleteByKey0(self.session.0, &self.sublayer) },
            "FwpmSubLayerDeleteByKey0",
        )
    }

    fn owned_filter_keys(&self, enumeration: HANDLE) -> Result<Vec<GUID>, String> {
        let mut keys = Vec::new();
        loop {
            let mut entries = null_mut();
            let mut count = 0;
            check(
                unsafe {
                    FwpmFilterEnum0(self.session.0, enumeration, 128, &mut entries, &mut count)
                },
                "FwpmFilterEnum0",
            )?;
            for index in 0..count {
                // Windows returns count pointers in this allocation.
                let entry = unsafe { &**entries.add(index as usize) };
                let key = entry.subLayerKey;
                if key.data1 == self.sublayer.data1
                    && key.data2 == self.sublayer.data2
                    && key.data3 == self.sublayer.data3
                    && key.data4 == self.sublayer.data4
                {
                    keys.push(entry.filterKey);
                }
            }
            free(entries);
            if count < 128 {
                return Ok(keys);
            }
        }
    }

    fn add_sublayer(&self) -> Result<(), String> {
        let label = if self.generation.is_some() {
            "AI Unlocker ChatGPT Desktop PAID"
        } else {
            "AI Unlocker PAID"
        };
        let name: Vec<u16> = label.encode_utf16().chain([0]).collect();
        let sublayer = FWPM_SUBLAYER0 {
            subLayerKey: self.sublayer,
            displayData: FWPM_DISPLAY_DATA0 {
                name: name.as_ptr().cast_mut(),
                ..Default::default()
            },
            flags: if self.persistent {
                FWPM_SUBLAYER_FLAG_PERSISTENT
            } else {
                0
            },
            weight: u16::MAX,
            ..Default::default()
        };
        let status = unsafe { FwpmSubLayerAdd0(self.session.0, &sublayer, null_mut()) };
        if status != FWP_E_ALREADY_EXISTS as u32 {
            return check(status, "FwpmSubLayerAdd0");
        }
        Ok(())
    }

    fn block(&self, layer: GUID, conditions: &mut [FWPM_FILTER_CONDITION0]) -> Result<(), String> {
        self.filter(layer, conditions, FWP_ACTION_BLOCK)
    }

    fn filter(
        &self,
        layer: GUID,
        conditions: &mut [FWPM_FILTER_CONDITION0],
        action: FWP_ACTION_TYPE,
    ) -> Result<(), String> {
        let key = if let Some(batch) = &self.generation {
            let index = batch.count.get();
            if index >= MAX_GUARD_FILTERS {
                return Err("Превышено число фильтров ChatGPT Desktop".into());
            }
            batch.count.set(index + 1);
            guard_filter_key(batch.nonce, index, false)
        } else {
            GUID::default()
        };
        self.filter_with_key(layer, conditions, action, key)
    }

    fn filter_with_key(
        &self,
        layer: GUID,
        conditions: &mut [FWPM_FILTER_CONDITION0],
        action: FWP_ACTION_TYPE,
        key: GUID,
    ) -> Result<(), String> {
        let acl = self
            .generation
            .as_ref()
            .map_or(null_mut(), |batch| batch.reader_acl.0);
        self.add_filter_with_acl(self.sublayer, layer, conditions, action, key, acl)
    }

    fn add_filter_with_acl(
        &self,
        sublayer: GUID,
        layer: GUID,
        conditions: &mut [FWPM_FILTER_CONDITION0],
        action: FWP_ACTION_TYPE,
        key: GUID,
        acl: *mut c_void,
    ) -> Result<(), String> {
        let name: Vec<u16> = "AI Unlocker PAID".encode_utf16().chain([0]).collect();
        let filter = FWPM_FILTER0 {
            filterKey: key,
            displayData: FWPM_DISPLAY_DATA0 {
                name: name.as_ptr().cast_mut(),
                ..Default::default()
            },
            flags: if action == FWP_ACTION_BLOCK {
                FWPM_FILTER_FLAG_CLEAR_ACTION_RIGHT
            } else {
                0
            } | if self.persistent {
                FWPM_FILTER_FLAG_PERSISTENT
            } else {
                0
            },
            layerKey: layer,
            subLayerKey: sublayer,
            numFilterConditions: conditions.len() as u32,
            filterCondition: conditions.as_mut_ptr(),
            // Listen exceptions are soft permits at a higher weight in this
            // sublayer only. A block in any other sublayer can still veto them.
            weight: if action == FWP_ACTION_PERMIT {
                FWP_VALUE0 {
                    r#type: FWP_UINT8,
                    Anonymous: FWP_VALUE0_0 { uint8: 15 },
                }
            } else {
                FWP_VALUE0::default()
            },
            action: FWPM_ACTION0 {
                r#type: action,
                ..Default::default()
            },
            ..Default::default()
        };
        let status = unsafe { FwpmFilterAdd0(self.session.0, &filter, acl, null_mut()) };
        if status == FWP_E_ALREADY_EXISTS as u32 && guid_value(&key) == guid_value(&CHATGPT_OWNER) {
            return Err(
                "ChatGPT Desktop уже защищён маршрутом PAID другой учётной записи Windows.".into(),
            );
        }
        check(status, "FwpmFilterAdd0")
    }

    fn seal_guard(&self, port: u16) -> Result<String, String> {
        let batch = self
            .generation
            .as_ref()
            .ok_or("Нет набора правил ChatGPT Desktop")?;
        let count = batch.count.get();
        let key = guard_filter_key(batch.nonce, count, true);
        // A separate persistent key binds the count to the installed generation.
        // Duplicating the existing listen block does not change policy ordering.
        for marker in [CHATGPT_OWNER, key] {
            self.filter_with_key(
                FWPM_LAYER_ALE_AUTH_LISTEN_V6,
                &mut [port_condition(
                    FWPM_CONDITION_IP_LOCAL_PORT,
                    FWP_MATCH_EQUAL,
                    port,
                )],
                FWP_ACTION_BLOCK,
                marker,
            )?;
        }
        Ok(format!("{:032x}.{count}", batch.nonce))
    }

    fn reserve_listener(&self, owners: &[AppId], port: u16) -> Result<(), String> {
        let local_port = port_condition(FWPM_CONDITION_IP_LOCAL_PORT, FWP_MATCH_EQUAL, port);
        for layer in [FWPM_LAYER_ALE_AUTH_LISTEN_V4, FWPM_LAYER_ALE_AUTH_LISTEN_V6] {
            for owner in owners {
                self.filter(
                    layer,
                    &mut [owner.condition(FWP_MATCH_EQUAL), local_port],
                    FWP_ACTION_PERMIT,
                )?;
            }
            self.block(layer, &mut [local_port])?;
        }
        Ok(())
    }

    fn allow_only_proxy(
        &self,
        identity: FWPM_FILTER_CONDITION0,
        port: u16,
        ipc_port: Option<u16>,
        allow_loopback_ports: bool,
        allow_private_lan: bool,
    ) -> Result<(), String> {
        // Independent blocks express the inverse of one allowed tuple. No
        // permit filter overrides a different policy (for example, a VPN kill switch).
        if allow_private_lan {
            let tcp = condition(
                FWPM_CONDITION_IP_PROTOCOL,
                FWP_MATCH_EQUAL,
                FWP_UINT8,
                FWP_CONDITION_VALUE0_0 { uint8: 6 },
            );
            for (addr, mask) in PRIVATE_IPV4_SUBNETS {
                let mut addr_mask = FWP_V4_ADDR_AND_MASK { addr, mask };
                let lan = condition(
                    FWPM_CONDITION_IP_REMOTE_ADDRESS,
                    FWP_MATCH_EQUAL,
                    FWP_V4_ADDR_MASK,
                    FWP_CONDITION_VALUE0_0 {
                        v4AddrMask: &mut addr_mask,
                    },
                );
                self.filter(
                    FWPM_LAYER_ALE_AUTH_CONNECT_V4,
                    &mut [identity, tcp, lan],
                    FWP_ACTION_PERMIT,
                )?;
            }
        }
        let remote = condition(
            FWPM_CONDITION_IP_REMOTE_ADDRESS,
            FWP_MATCH_NOT_EQUAL,
            FWP_UINT32,
            FWP_CONDITION_VALUE0_0 { uint32: LOOPBACK },
        );
        let not_tcp = condition(
            FWPM_CONDITION_IP_PROTOCOL,
            FWP_MATCH_NOT_EQUAL,
            FWP_UINT8,
            FWP_CONDITION_VALUE0_0 { uint8: 6 },
        );
        for rejected in [remote, not_tcp] {
            self.block(FWPM_LAYER_ALE_AUTH_CONNECT_V4, &mut [identity, rejected])?;
        }

        if !allow_loopback_ports {
            // Missing tuples are blocked as ranges. Repeating a condition on the
            // same field in WFP is OR, so two inequalities would block every port.
            let allowed = ipc_port.map_or([port, port], |ipc| [port.min(ipc), port.max(ipc)]);
            let bounds = [
                (0, u32::from(allowed[0])),
                (u32::from(allowed[0]) + 1, u32::from(allowed[1])),
                (u32::from(allowed[1]) + 1, 65_536),
            ];
            for (start, end) in bounds {
                if start < end {
                    let mut range = FWP_RANGE0 {
                        valueLow: port_value(start as u16),
                        valueHigh: port_value((end - 1) as u16),
                    };
                    let rejected = condition(
                        FWPM_CONDITION_IP_REMOTE_PORT,
                        FWP_MATCH_RANGE,
                        FWP_RANGE_TYPE,
                        FWP_CONDITION_VALUE0_0 {
                            rangeValue: &mut range,
                        },
                    );
                    self.block(FWPM_LAYER_ALE_AUTH_CONNECT_V4, &mut [identity, rejected])?;
                }
            }
        }
        self.block(FWPM_LAYER_ALE_AUTH_CONNECT_V6, &mut [identity])?;

        // Incoming loopback TCP is used by local login callbacks and IDE IPC.
        for rejected in [remote, not_tcp] {
            self.block(
                FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4,
                &mut [identity, rejected],
            )?;
        }
        self.block(FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6, &mut [identity])
    }

    fn find_layer_field_type(&self, field_key: &GUID) -> Result<Option<FWP_DATA_TYPE>, String> {
        let mut common = None;
        for key in [
            FWPM_LAYER_ALE_AUTH_CONNECT_V4,
            FWPM_LAYER_ALE_AUTH_CONNECT_V6,
            FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4,
            FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6,
        ] {
            let mut layer = null_mut();
            check(
                unsafe { FwpmLayerGetByKey0(self.session.0, &key, &mut layer) },
                "FwpmLayerGetByKey0",
            )?;
            let layer_ref = unsafe { &*layer };
            let fields = unsafe {
                std::slice::from_raw_parts(layer_ref.field, layer_ref.numFields as usize)
            };
            let kind = fields
                .iter()
                .find(|field| {
                    !field.fieldKey.is_null()
                        && guid_value(unsafe { &*field.fieldKey }) == guid_value(field_key)
                })
                .map(|field| field.dataType);
            free(layer);
            let Some(kind) = kind else {
                return Ok(None);
            };
            if common.is_some_and(|prior| prior != kind) {
                return Ok(None);
            }
            common = Some(kind);
        }
        Ok(common)
    }

    fn family_candidates(&self) -> Result<Vec<FamilyField>, String> {
        // Query the platform's installed schema. Older Windows 10 builds omit
        // ALE_PACKAGE_FAMILY_NAME, and some builds do not populate it for
        // runFullTrust Desktop Bridge tokens; WIN://SYSAPPID via ALE_USER_ID
        // evaluates the package claim directly from the process token.
        let mut candidates = Vec::new();
        if let Some(kind) = self.find_layer_field_type(&FAMILY_NAME)? {
            candidates.push(FamilyField {
                key: FAMILY_NAME,
                kind,
            });
        }
        if let Some(kind) = self.find_layer_field_type(&FWPM_CONDITION_ALE_USER_ID)? {
            if matches!(
                kind,
                FWP_SECURITY_DESCRIPTOR_TYPE
                    | FWP_TOKEN_INFORMATION_TYPE
                    | FWP_TOKEN_ACCESS_INFORMATION_TYPE
            ) {
                candidates.push(FamilyField {
                    key: FWPM_CONDITION_ALE_USER_ID,
                    kind,
                });
            }
        }
        if candidates.is_empty() {
            return Err(
                "Windows не поддерживает фильтрацию по семейству MSIX на всех слоях WFP.".into(),
            );
        }
        Ok(candidates)
    }

    #[cfg(test)]
    fn family_field(&self) -> Result<FamilyField, String> {
        Ok(self.family_candidates()?[0])
    }

    fn allow_package_family(
        &self,
        name: &str,
        field: FamilyField,
        port: u16,
        ipc_port: Option<u16>,
    ) -> Result<(), String> {
        Self::with_family_conditions(name, field, |identity| {
            self.allow_only_proxy(identity, port, ipc_port, false, false)
        })
    }

    fn allow_service_sid(
        &self,
        sid: &str,
        port: u16,
        ipc_port: Option<u16>,
    ) -> Result<(), String> {
        let parts: Vec<_> = sid
            .strip_prefix("S-1-5-80-")
            .unwrap_or("")
            .split('-')
            .collect();
        if parts.len() != 5 || !parts.iter().all(|n| n.parse::<u32>().is_ok()) {
            return Err("Недопустимый SID службы ChatGPT Desktop".into());
        }
        let (sd, size) = sddl(&format!(
            "O:SYG:SYD:(A;;0x{FWP_ACTRL_MATCH_FILTER:x};;;{sid})"
        ))?;
        let mut blob = FWP_BYTE_BLOB {
            size,
            data: sd.0.cast(),
        };
        self.allow_only_proxy(
            condition(
                FWPM_CONDITION_ALE_USER_ID,
                FWP_MATCH_EQUAL,
                FWP_SECURITY_DESCRIPTOR_TYPE,
                FWP_CONDITION_VALUE0_0 { sd: &mut blob },
            ),
            port,
            ipc_port,
            false,
            false,
        )
    }

    fn with_family_conditions(
        name: &str,
        field: FamilyField,
        mut apply: impl FnMut(FWPM_FILTER_CONDITION0) -> Result<(), String>,
    ) -> Result<(), String> {
        if !valid_family(name) {
            return Err("Недопустимое имя семейства MSIX".into());
        }
        let is_family_name = guid_value(&field.key) == guid_value(&FAMILY_NAME);
        match field.kind {
            FWP_UNICODE_STRING_TYPE if is_family_name => {
                let mut wide: Vec<u16> = name.encode_utf16().chain([0]).collect();
                apply(condition(
                    field.key,
                    FWP_MATCH_EQUAL_CASE_INSENSITIVE,
                    FWP_UNICODE_STRING_TYPE,
                    FWP_CONDITION_VALUE0_0 {
                        unicodeString: wide.as_mut_ptr(),
                    },
                ))
            }
            FWP_BYTE_BLOB_TYPE if is_family_name => {
                // BFE may expose an opaque counted UTF-16 field. Cover both
                // counted and NUL-terminated forms without any wildcard.
                for spelling in [name.to_owned(), name.to_ascii_lowercase()] {
                    let mut wide: Vec<u16> = spelling.encode_utf16().chain([0]).collect();
                    for units in [wide.len(), wide.len() - 1] {
                        let mut blob = FWP_BYTE_BLOB {
                            size: (units * 2) as u32,
                            data: wide.as_mut_ptr().cast(),
                        };
                        apply(condition(
                            field.key,
                            FWP_MATCH_EQUAL,
                            field.kind,
                            FWP_CONDITION_VALUE0_0 {
                                byteBlob: &mut blob,
                            },
                        ))?;
                    }
                }
                Ok(())
            }
            FWP_SECURITY_DESCRIPTOR_TYPE
            | FWP_TOKEN_INFORMATION_TYPE
            | FWP_TOKEN_ACCESS_INFORMATION_TYPE => {
                // Win32 documents the management PFN condition as a security
                // descriptor. SYSAPPID contains the exact signed package family.
                let acl = format!("O:SYG:SYD:(XA;;0x{FWP_ACTRL_MATCH_FILTER:x};;;WD;(WIN://SYSAPPID Contains \"{name}\"))");
                let (sd, size) = sddl(&acl)?;
                let mut blob = FWP_BYTE_BLOB {
                    size,
                    data: sd.0.cast(),
                };
                apply(condition(
                    field.key,
                    FWP_MATCH_EQUAL,
                    FWP_SECURITY_DESCRIPTOR_TYPE,
                    FWP_CONDITION_VALUE0_0 { sd: &mut blob },
                ))
            }
            _ => Err(format!(
                "Windows вернула неподдерживаемый тип семейства MSIX в WFP ({})",
                field.kind
            )),
        }
    }
}

fn free<T>(data: *mut T) {
    if !data.is_null() {
        let mut memory: *mut c_void = data.cast();
        unsafe { FwpmFreeMemory0(&mut memory) };
    }
}

fn decode_app_id_blob(blob: *const FWP_BYTE_BLOB) -> Option<String> {
    if blob.is_null() {
        return None;
    }
    let blob = unsafe { &*blob };
    if blob.data.is_null() || blob.size < 2 || blob.size % 2 != 0 {
        return None;
    }
    let bytes = unsafe { std::slice::from_raw_parts(blob.data, blob.size as usize) };
    let mut units: Vec<u16> = bytes
        .chunks_exact(2)
        .map(|chunk| u16::from_le_bytes([chunk[0], chunk[1]]))
        .collect();
    while units.last() == Some(&0) {
        units.pop();
    }
    if units.is_empty() {
        return None;
    }
    Some(String::from_utf16_lossy(&units).to_ascii_lowercase())
}

struct AppId(*mut FWP_BYTE_BLOB);

impl AppId {
    fn from_path(path: &Path) -> Result<Self, String> {
        let wide: Vec<u16> = path.as_os_str().encode_wide().chain([0]).collect();
        let mut blob = null_mut();
        check(
            unsafe { FwpmGetAppIdFromFileName0(wide.as_ptr(), &mut blob) },
            &format!("FwpmGetAppIdFromFileName0 ({})", path.display()),
        )?;
        Ok(Self(blob))
    }

    fn to_string_lossy(&self) -> Option<String> {
        decode_app_id_blob(self.0)
    }

    fn condition(&self, match_type: FWP_MATCH_TYPE) -> FWPM_FILTER_CONDITION0 {
        condition(
            FWPM_CONDITION_ALE_APP_ID,
            match_type,
            FWP_BYTE_BLOB_TYPE,
            FWP_CONDITION_VALUE0_0 { byteBlob: self.0 },
        )
    }
}

pub(super) fn app_id_string(path: &Path) -> Result<String, String> {
    AppId::from_path(path)?
        .to_string_lossy()
        .ok_or_else(|| format!("Пустой или некорректный WFP App ID для {}", path.display()))
}

impl Drop for AppId {
    fn drop(&mut self) {
        free(self.0);
    }
}

struct PackageSid(PSID);

impl PackageSid {
    fn from_name(name: &str) -> Result<Self, String> {
        let wide: Vec<u16> = name.encode_utf16().chain([0]).collect();
        let mut sid = null_mut();
        check(
            unsafe { DeriveAppContainerSidFromAppContainerName(wide.as_ptr(), &mut sid) } as u32,
            "DeriveAppContainerSidFromAppContainerName",
        )?;
        Ok(Self(sid))
    }

    fn condition(&self) -> FWPM_FILTER_CONDITION0 {
        condition(
            FWPM_CONDITION_ALE_PACKAGE_ID,
            FWP_MATCH_EQUAL,
            FWP_SID,
            FWP_CONDITION_VALUE0_0 { sid: self.0.cast() },
        )
    }
}

impl Drop for PackageSid {
    fn drop(&mut self) {
        unsafe { FreeSid(self.0) };
    }
}

fn condition(
    field: GUID,
    compare: FWP_MATCH_TYPE,
    value_type: FWP_DATA_TYPE,
    value: FWP_CONDITION_VALUE0_0,
) -> FWPM_FILTER_CONDITION0 {
    FWPM_FILTER_CONDITION0 {
        fieldKey: field,
        matchType: compare,
        conditionValue: FWP_CONDITION_VALUE0 {
            r#type: value_type,
            Anonymous: value,
        },
    }
}

fn port_condition(field: GUID, compare: FWP_MATCH_TYPE, port: u16) -> FWPM_FILTER_CONDITION0 {
    condition(
        field,
        compare,
        FWP_UINT16,
        FWP_CONDITION_VALUE0_0 { uint16: port },
    )
}

fn port_value(port: u16) -> FWP_VALUE0 {
    FWP_VALUE0 {
        r#type: FWP_UINT16,
        Anonymous: FWP_VALUE0_0 { uint16: port },
    }
}

pub(super) struct IdeIpc<'a> {
    pub port: u16,
    pub programs: &'a [PathBuf],
    pub listeners: &'a [PathBuf],
}

pub(super) struct DesktopExtraProxy<'a> {
    pub port: u16,
    pub programs: &'a [PathBuf],
}

pub(super) struct ChatGptGuard<'a> {
    pub programs: &'a [PathBuf],
    pub packages: &'a [&'a str],
    pub ipc_port: Option<u16>,
}

fn valid_family(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 255
        && name
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'.' | b'-'))
}

pub(super) const FAMILY_PROBE_FLAG: &str = "--chatgpt-family-probe";

fn probe_local_connect(source_port: u16, paid_port: u16) -> Result<i32, String> {
    use socket2::{Domain, Protocol, Socket, Type};
    use std::net::{Ipv4Addr, SocketAddr};
    use std::time::Duration;

    let socket =
        Socket::new(Domain::IPV4, Type::STREAM, Some(Protocol::TCP)).map_err(|e| e.to_string())?;
    socket
        .set_linger(Some(Duration::ZERO))
        .map_err(|e| e.to_string())?;
    let local = SocketAddr::from((Ipv4Addr::LOCALHOST, source_port));
    socket.bind(&local.into()).map_err(|e| e.to_string())?;
    let remote = SocketAddr::from((Ipv4Addr::LOCALHOST, paid_port));
    Ok(
        match socket.connect_timeout(&remote.into(), Duration::from_secs(3)) {
            Ok(()) => 0,
            Err(err) => err.raw_os_error().unwrap_or(1),
        },
    )
}

pub(super) fn run_family_probe(
    pipe_name: &str,
    source_port: u16,
    paid_port: u16,
) -> Result<(), String> {
    use std::io::Write;
    use std::time::Duration;

    #[link(name = "kernel32")]
    extern "system" {
        fn GetCurrentPackageFamilyName(
            package_family_name_length: *mut u32,
            package_family_name: *mut u16,
        ) -> i32;
    }

    let message = (|| -> Result<String, String> {
        let mut len: u32 = 256;
        let mut wide = vec![0u16; len as usize];
        let rc = unsafe { GetCurrentPackageFamilyName(&mut len, wide.as_mut_ptr()) };
        if rc != 0 {
            return Err("Windows launched the probe without its package identity.".into());
        }
        let actual_len = wide.iter().position(|&c| c == 0).unwrap_or(wide.len());
        let family = String::from_utf16_lossy(&wide[..actual_len]);
        let code = probe_local_connect(source_port, paid_port)?;
        Ok(format!("{family} {code}"))
    })();

    let line = match message {
        Ok(ok) => ok,
        Err(err) => format!("ERROR {err}"),
    };
    let pipe_path = format!(r"\\.\pipe\{pipe_name}");
    for _ in 0..40 {
        match std::fs::OpenOptions::new().write(true).open(&pipe_path) {
            Ok(mut pipe) => {
                writeln!(pipe, "{line}").map_err(|e| e.to_string())?;
                pipe.flush().map_err(|e| e.to_string())?;
                return Ok(());
            }
            Err(_) => std::thread::sleep(Duration::from_millis(50)),
        }
    }
    Err(format!("Failed to connect probe pipe {pipe_path}"))
}

fn canonical_win32_exe(path: &Path) -> Option<PathBuf> {
    let canonical = std::fs::canonicalize(path).ok()?;
    let text = canonical.to_string_lossy();
    let stripped = text.strip_prefix(r"\\?\").unwrap_or(&text);
    if stripped.starts_with(r"\\") {
        return None;
    }
    let resolved = PathBuf::from(stripped);
    resolved.is_file().then_some(resolved)
}

fn prove_family_filter(
    families: &[&str],
    paid_port: u16,
    field: FamilyField,
    probe_image: &Path,
    use_native: bool,
) -> Result<Vec<String>, String> {
    if !families.iter().all(|name| valid_family(name)) {
        return Err("Недопустимое имя семейства MSIX".into());
    }
    let image = AppId::from_path(probe_image)?;
    let source_port = std::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
        .and_then(|socket| socket.local_addr())
        .map_err(|error| error.to_string())?
        .port();
    let ps_families = families
        .iter()
        .map(|name| format!("'{name}'"))
        .collect::<Vec<_>>()
        .join(",");
    let probe_path_ps = probe_image.to_string_lossy().replace('\'', "''");
    let run = |expected: i32| {
        let script = format!(
            "$families=@({ps_families})\n$paidPort={paid_port}\n$sourcePort={source_port}\n$expected={expected}\n$probeImage='{probe_path_ps}'\n$nativeProbe=${}\n$nativeFlag='{FAMILY_PROBE_FLAG}'\n{}",
            if use_native { "true" } else { "false" },
            include_str!("paid_family_probe.ps1")
        );
        let result = crate::utils::powershell_within(&script, std::time::Duration::from_secs(60))
            .ok_or("Истекло время проверки сетевого фильтра ChatGPT Desktop.")?;
        if result.status.success() {
            let mut sids: Vec<String> = String::from_utf8_lossy(&result.stdout)
                .lines()
                .filter_map(|line| line.trim().strip_prefix("service-sid="))
                .map(str::to_owned)
                .collect();
            sids.sort();
            sids.dedup();
            return Ok(sids);
        }
        Err(format!(
            "Windows не подтвердила сетевой фильтр семейства ChatGPT Desktop: {}",
            String::from_utf8_lossy(&result.stderr).trim()
        ))
    };
    // Both probes use the existing PAID listener. On reapply the previous
    // installed guard can stay in effect. The dynamic rule affects only
    // System32 PowerShell, from this source port, within the given package.
    let services = run(0)?;
    let mut test_layer = GUID::default();
    check(unsafe { UuidCreate(&mut test_layer) } as u32, "UuidCreate")?;
    let probe = Engine::open(test_layer, false)?;
    probe.transaction(|| {
        probe.add_sublayer()?;
        for family in families {
            Engine::with_family_conditions(family, field, |identity| {
                probe.block(
                    FWPM_LAYER_ALE_AUTH_CONNECT_V4,
                    &mut [
                        image.condition(FWP_MATCH_EQUAL),
                        identity,
                        port_condition(FWPM_CONDITION_IP_LOCAL_PORT, FWP_MATCH_EQUAL, source_port),
                        port_condition(FWPM_CONDITION_IP_REMOTE_PORT, FWP_MATCH_EQUAL, paid_port),
                        condition(
                            FWPM_CONDITION_IP_REMOTE_ADDRESS,
                            FWP_MATCH_EQUAL,
                            FWP_UINT32,
                            FWP_CONDITION_VALUE0_0 { uint32: LOOPBACK },
                        ),
                        condition(
                            FWPM_CONDITION_IP_PROTOCOL,
                            FWP_MATCH_EQUAL,
                            FWP_UINT8,
                            FWP_CONDITION_VALUE0_0 { uint8: 6 },
                        ),
                    ],
                )
            })?;
        }
        Ok(())
    })?;
    let control = if use_native {
        probe_local_connect(source_port, paid_port)?
    } else {
        let ctrl = format!(
            "$s=[Net.Sockets.Socket]::new([Net.Sockets.AddressFamily]::InterNetwork,[Net.Sockets.SocketType]::Stream,[Net.Sockets.ProtocolType]::Tcp); try {{ $s.ExclusiveAddressUse=$true; $s.LingerState=[Net.Sockets.LingerOption]::new($true,0); $s.Bind([Net.IPEndPoint]::new([Net.IPAddress]::Loopback,{source_port})); $c=0; try {{ $s.Connect([Net.IPAddress]::Loopback,{paid_port}) }} catch {{ $c=$_.Exception.GetBaseException().NativeErrorCode }}; Write-Output $c }} finally {{ $s.Dispose() }}"
        );
        crate::utils::powershell_within(&ctrl, std::time::Duration::from_secs(15))
            .and_then(|o| {
                String::from_utf8_lossy(&o.stdout)
                    .trim()
                    .parse::<i32>()
                    .ok()
            })
            .ok_or("Не удалось выполнить контрольную проверку фильтра семейства MSIX.")?
    };
    if control != 0 {
        return Err(format!(
            "Фильтр семейства MSIX заблокировал обычный процесс вне пакета (Winsock {control})."
        ));
    }
    if run(10013)? != services {
        return Err("Список служб ChatGPT Desktop изменился во время проверки.".into());
    }
    Ok(services)
}

fn format_chatgpt_service_sid_error(stderr: &str) -> String {
    if stderr.contains("has no supported LocalSystem service SID") {
        "Служба ChatGPT Desktop настроена нестандартно и не поддерживается. Сначала перезагрузите ПК и попробуйте включить PAID снова (если ошибка повторится — переустановите ChatGPT Desktop).".into()
    } else {
        "Не удалось определить SID службы ChatGPT Desktop — служба не синхронизирована с Windows (обычно после обновления или удаления ChatGPT Desktop). Сначала перезагрузите ПК и попробуйте включить PAID снова.".into()
    }
}

/// Service SIDs of `CodexSandboxService.<package name>` without a package
/// probe. Same checks as the probe script: LocalSystem with a service SID.
fn chatgpt_service_sids(families: &[&str]) -> Result<Vec<String>, String> {
    if !families.iter().all(|name| valid_family(name)) {
        return Err("Недопустимое имя семейства MSIX".into());
    }
    let ps_families = families
        .iter()
        .map(|name| format!("'{name}'"))
        .collect::<Vec<_>>()
        .join(",");
    let script = format!(
        r#"$ErrorActionPreference='Stop'
[Console]::OutputEncoding = [Text.Encoding]::UTF8
try {{
    foreach ($family in @({ps_families})) {{
        $serviceName = 'CodexSandboxService.' + $family.Split('_')[0]
        $serviceKey = Join-Path 'HKLM:\SYSTEM\CurrentControlSet\Services' $serviceName
        if (Test-Path -LiteralPath $serviceKey) {{
            $service = Get-ItemProperty -LiteralPath $serviceKey
            if ($service.ObjectName -ne 'LocalSystem' -or $service.ServiceSidType -notin @(1, 3)) {{
                throw "$serviceName has no supported LocalSystem service SID."
            }}
            try {{
                $account = [Security.Principal.NTAccount]::new('NT SERVICE', $serviceName)
                $sid = $account.Translate([Security.Principal.SecurityIdentifier]).Value
            }} catch {{
                $sha = [Security.Cryptography.SHA1CryptoServiceProvider]::new()
                try {{
                    $hash = $sha.ComputeHash([Text.Encoding]::Unicode.GetBytes($serviceName.ToUpperInvariant()))
                }} finally {{
                    $sha.Dispose()
                }}
                $sid = 'S-1-5-80-' + ((0..4 | ForEach-Object {{ [BitConverter]::ToUInt32($hash, $_ * 4) }}) -join '-')
            }}
            Write-Output "service-sid=$sid"
        }}
    }}
}} catch {{
    [Console]::Error.WriteLine($_.Exception.Message)
    exit 1
}}"#
    );
    let result = crate::utils::powershell_within(&script, std::time::Duration::from_secs(30))
        .ok_or("Истекло время поиска службы ChatGPT Desktop. Сначала перезагрузите ПК и попробуйте включить PAID снова.")?;
    if !result.status.success() {
        let stderr = String::from_utf8_lossy(&result.stderr);
        let stderr = stderr.trim();
        crate::dns_forwarder::log_proxy(&format!(
            "ChatGPT Desktop service SID lookup failed: {stderr}"
        ));
        return Err(format_chatgpt_service_sid_error(stderr));
    }
    let mut sids: Vec<String> = String::from_utf8_lossy(&result.stdout)
        .lines()
        .filter_map(|line| line.trim().strip_prefix("service-sid="))
        .map(str::to_owned)
        .collect();
    sids.sort();
    sids.dedup();
    Ok(sids)
}

/// The proven family field and service SIDs. `None` for the field means this
/// Windows (typically Windows 10) confirmed neither ALE_PACKAGE_FAMILY_NAME
/// nor WIN://SYSAPPID; the guard then rests on the package's App IDs, its
/// AppContainer SID and the sandbox service SID, which cover every image the
/// package ships but not a system binary (cmd.exe, powershell.exe) launched
/// with the package token.
fn select_family_filter(
    guard: &Engine,
    families: &[&str],
    paid_port: u16,
) -> Result<(Option<FamilyField>, Vec<String>), String> {
    match prove_any_family_filter(guard, families, paid_port) {
        Ok((field, services)) => Ok((Some(field), services)),
        Err(err) => {
            let services = chatgpt_service_sids(families)?;
            crate::dns_forwarder::log_proxy(&format!(
                "ChatGPT Desktop: WFP family filter unavailable ({err}). Guard uses package EXE App IDs, package SID and {} service SID(s); system binaries started with the package token are not covered.",
                services.len()
            ));
            Ok((None, services))
        }
    }
}

fn prove_any_family_filter(
    guard: &Engine,
    families: &[&str],
    paid_port: u16,
) -> Result<(FamilyField, Vec<String>), String> {
    let candidates = guard.family_candidates()?;
    let ps_exe = PathBuf::from(std::env::var_os("SystemRoot").ok_or("Не найден каталог Windows")?)
        .join(r"System32\WindowsPowerShell\v1.0\powershell.exe");
    let native_exe = std::env::current_exe()
        .ok()
        .and_then(|p| canonical_win32_exe(&p));
    let mut probe_images = Vec::new();
    if let Some(exe) = native_exe {
        probe_images.push((exe, true));
    }
    if ps_exe.is_file() {
        probe_images.push((ps_exe, false));
    }
    let mut last_err = None;
    for (probe_image, use_native) in &probe_images {
        for &field in &candidates {
            match prove_family_filter(families, paid_port, field, probe_image, *use_native) {
                Ok(services) => return Ok((field, services)),
                Err(err) => {
                    crate::dns_forwarder::log_proxy(&format!(
                        "WFP family filter candidate {:032x} (native={use_native}) failed probe: {err}",
                        guid_value(&field.key)
                    ));
                    last_err = Some(err);
                }
            }
        }
    }
    Err(last_err.unwrap_or_else(|| {
        "Windows не подтвердила сетевой фильтр семейства ChatGPT Desktop.".into()
    }))
}

pub(super) fn verify_app_ids(programs: &[PathBuf]) -> Result<(), String> {
    for path in programs {
        AppId::from_path(path)?;
    }
    Ok(())
}

pub(super) enum InstallError {
    ChatGpt(String),
    Other(String),
}

impl InstallError {
    pub(super) fn into_string(self) -> String {
        match self {
            Self::ChatGpt(msg) | Self::Other(msg) => msg,
        }
    }
}

pub(super) fn install(
    programs: &[PathBuf],
    packages: &[&str],
    relay: &Path,
    port: u16,
    ide_ipc: Option<IdeIpc<'_>>,
    desktop_extra: Option<DesktopExtraProxy<'_>>,
    loopback_programs: &[PathBuf],
    chatgpt: Option<ChatGptGuard<'_>>,
) -> Result<String, InstallError> {
    let relay_owners = [AppId::from_path(relay).map_err(InstallError::Other)?];
    let programs: Vec<(AppId, Option<u16>, bool)> = programs
        .iter()
        .map(|path| {
            let ipc = ide_ipc.as_ref().filter(|ipc| ipc.programs.contains(path));
            let extra = desktop_extra
                .as_ref()
                .filter(|extra| extra.programs.contains(path))
                .map(|extra| extra.port);
            let allow_loopback = loopback_programs.contains(path);
            Ok((
                AppId::from_path(path).map_err(InstallError::Other)?,
                ipc.map(|rule| rule.port).or(extra),
                allow_loopback,
            ))
        })
        .collect::<Result<_, InstallError>>()?;
    let engine = Engine::open(SUBLAYER, true).map_err(InstallError::Other)?;
    let sid = current_sid().map_err(InstallError::Other)?;
    let has_chatgpt = chatgpt.is_some();
    let guard = engine.chatgpt_layer(&sid, has_chatgpt).map_err(|e| {
        if has_chatgpt {
            InstallError::ChatGpt(e)
        } else {
            InstallError::Other(e)
        }
    })?;
    let verified = chatgpt
        .as_ref()
        .map(|targets| select_family_filter(&guard, targets.packages, port))
        .transpose()
        .map_err(InstallError::ChatGpt)?;
    let mut receipt = String::new();
    engine.transaction_res(
        || {
            guard.delete_sublayer().map_err(InstallError::Other)?;
            if let (Some(targets), Some((family_field, services))) = (chatgpt, verified) {
                (|| -> Result<(), String> {
                    if targets.programs.is_empty() || targets.packages.is_empty() {
                        return Err(
                            "Не найдены процессы и семейство MSIX для защиты ChatGPT Desktop"
                                .into(),
                        );
                    }
                    guard.add_sublayer()?;
                    for name in targets.packages {
                        if let Some(field) = family_field {
                            guard.allow_package_family(name, field, port, targets.ipc_port)?;
                        }
                        guard.allow_only_proxy(
                            PackageSid::from_name(name)?.condition(),
                            port,
                            targets.ipc_port,
                            false,
                            false,
                        )?;
                    }
                    for sid in &services {
                        guard.allow_service_sid(sid, port, targets.ipc_port)?;
                    }
                    for path in targets.programs {
                        guard.allow_only_proxy(
                            AppId::from_path(path)?.condition(FWP_MATCH_EQUAL),
                            port,
                            targets.ipc_port,
                            false,
                            false,
                        )?;
                    }
                    guard.reserve_listener(&relay_owners, port)?;
                    receipt = guard.seal_guard(port)?;
                    Ok(())
                })()
                .map_err(InstallError::ChatGpt)?;
            }
            engine.add_sublayer().map_err(InstallError::Other)?;
            engine.clear_filters().map_err(InstallError::Other)?;
            for (program, second_port, allow_loopback) in &programs {
                engine
                    .allow_only_proxy(
                        program.condition(FWP_MATCH_EQUAL),
                        port,
                        *second_port,
                        *allow_loopback,
                        true,
                    )
                    .map_err(InstallError::Other)?;
            }

            for package in packages {
                let sid = PackageSid::from_name(package).map_err(InstallError::Other)?;
                engine
                    .allow_only_proxy(sid.condition(), port, None, false, true)
                    .map_err(InstallError::Other)?;
            }

            engine
                .reserve_listener(&relay_owners, port)
                .map_err(InstallError::Other)?;
            if let Some(extra) = desktop_extra.filter(|extra| extra.port != port) {
                engine
                    .reserve_listener(&relay_owners, extra.port)
                    .map_err(InstallError::Other)?;
            }
            if let Some(ipc) = ide_ipc {
                let owners: Vec<AppId> = ipc
                    .listeners
                    .iter()
                    .map(|owner| AppId::from_path(owner))
                    .collect::<Result<_, _>>()
                    .map_err(InstallError::Other)?;
                engine
                    .reserve_listener(&owners, ipc.port)
                    .map_err(InstallError::Other)?;
            }
            Ok(())
        },
        InstallError::Other,
    )?;
    Ok(receipt)
}

pub(super) fn refresh_listener_owners(relay: &Path, ports: &[u16]) -> Result<bool, String> {
    if ports.is_empty() {
        return Ok(false);
    }
    let desired = AppId::from_path(relay)?;
    let desired_id = desired
        .to_string_lossy()
        .ok_or_else(|| format!("Пустой или некорректный WFP App ID для {}", relay.display()))?;
    let engine = Engine::open(SUBLAYER, true)?;
    let sid = current_sid()?;
    let guard_key = guard_sublayer(&sid);

    let mut enumeration = null_mut();
    check(
        unsafe { FwpmFilterCreateEnumHandle0(engine.session.0, null(), &mut enumeration) },
        "FwpmFilterCreateEnumHandle0",
    )?;
    let stale_result = collect_stale_listener_filters(
        engine.session.0,
        enumeration,
        &guard_key,
        ports,
        &desired_id,
    );
    let close_result = check(
        unsafe { FwpmFilterDestroyEnumHandle0(engine.session.0, enumeration) },
        "FwpmFilterDestroyEnumHandle0",
    );
    let stale = stale_result?;
    close_result?;
    if stale.is_empty() {
        return Ok(false);
    }

    let any_guard = stale.iter().any(|item| item.is_guard);
    let guard_sd = if any_guard {
        let acl = format!("D:(A;;GA;;;SY)(A;;GA;;;BA)(A;;0x{FWPM_ACTRL_READ:x};;;{sid})");
        Some(sddl(&acl)?.0)
    } else {
        None
    };
    let guard_acl = guard_sd.as_ref().map_or(null_mut(), |sd| sd.0);

    engine.transaction(|| {
        for item in &stale {
            check(
                unsafe { FwpmFilterDeleteByKey0(engine.session.0, &item.filter_key) },
                "FwpmFilterDeleteByKey0",
            )?;
            let acl = if item.is_guard { guard_acl } else { null_mut() };
            engine.add_filter_with_acl(
                item.sublayer_key,
                item.layer_key,
                &mut [
                    desired.condition(FWP_MATCH_EQUAL),
                    port_condition(FWPM_CONDITION_IP_LOCAL_PORT, FWP_MATCH_EQUAL, item.port),
                ],
                FWP_ACTION_PERMIT,
                item.filter_key,
                acl,
            )?;
        }
        Ok(())
    })?;
    Ok(true)
}

struct StaleListenerFilter {
    filter_key: GUID,
    sublayer_key: GUID,
    layer_key: GUID,
    port: u16,
    is_guard: bool,
}

fn collect_stale_listener_filters(
    session: HANDLE,
    enumeration: HANDLE,
    guard_key: &GUID,
    ports: &[u16],
    desired_id: &str,
) -> Result<Vec<StaleListenerFilter>, String> {
    let mut stale = Vec::new();
    let sublayer_val = guid_value(&SUBLAYER);
    let guard_val = guid_value(guard_key);
    let v4_val = guid_value(&FWPM_LAYER_ALE_AUTH_LISTEN_V4);
    let v6_val = guid_value(&FWPM_LAYER_ALE_AUTH_LISTEN_V6);
    let port_field = guid_value(&FWPM_CONDITION_IP_LOCAL_PORT);
    let app_field = guid_value(&FWPM_CONDITION_ALE_APP_ID);

    loop {
        let mut entries = null_mut();
        let mut count = 0;
        check(
            unsafe { FwpmFilterEnum0(session, enumeration, 128, &mut entries, &mut count) },
            "FwpmFilterEnum0",
        )?;
        for index in 0..count {
            let entry = unsafe { &**entries.add(index as usize) };
            let entry_sublayer = guid_value(&entry.subLayerKey);
            let is_guard = entry_sublayer == guard_val;
            if entry_sublayer != sublayer_val && !is_guard {
                continue;
            }
            let entry_layer = guid_value(&entry.layerKey);
            if entry_layer != v4_val && entry_layer != v6_val {
                continue;
            }
            if entry.action.r#type != FWP_ACTION_PERMIT
                || entry.numFilterConditions == 0
                || entry.filterCondition.is_null()
            {
                continue;
            }
            let conds = unsafe {
                std::slice::from_raw_parts(entry.filterCondition, entry.numFilterConditions as usize)
            };
            let matched_port = conds.iter().find_map(|c| {
                (guid_value(&c.fieldKey) == port_field
                    && c.matchType == FWP_MATCH_EQUAL
                    && c.conditionValue.r#type == FWP_UINT16)
                    .then(|| unsafe { c.conditionValue.Anonymous.uint16 })
                    .filter(|p| ports.contains(p))
            });
            let Some(port) = matched_port else {
                continue;
            };
            let app_id = conds.iter().find_map(|c| {
                (guid_value(&c.fieldKey) == app_field
                    && c.matchType == FWP_MATCH_EQUAL
                    && c.conditionValue.r#type == FWP_BYTE_BLOB_TYPE)
                    .then(|| decode_app_id_blob(unsafe { c.conditionValue.Anonymous.byteBlob }))
                    .flatten()
            });
            if app_id.is_some_and(|existing| existing != desired_id) {
                stale.push(StaleListenerFilter {
                    filter_key: entry.filterKey,
                    sublayer_key: entry.subLayerKey,
                    layer_key: entry.layerKey,
                    port,
                    is_guard,
                });
            }
        }
        free(entries);
        if count < 128 {
            return Ok(stale);
        }
    }
}

pub(super) fn remove() -> Result<(), String> {
    let engine = Engine::open(SUBLAYER, true)?;
    let guard = engine.chatgpt_layer(&current_sid()?, false)?;
    engine.transaction(|| {
        engine.delete_sublayer()?;
        guard.delete_sublayer()
    })
}

fn parse_receipt(receipt: &str) -> Option<(u128, u32)> {
    let (nonce, count) = receipt.split_once('.')?;
    if nonce.len() != 32 || count.len() > 5 {
        return None;
    }
    let nonce = u128::from_str_radix(nonce, 16).ok()?;
    let count = count.parse().ok()?;
    (nonce != 0 && (1..=MAX_GUARD_FILTERS).contains(&count)).then_some((nonce, count))
}

fn extract_sysappid_family_from_sddl(sddl_str: &str) -> Option<String> {
    let lower = sddl_str.to_ascii_lowercase();
    let mut from = 0;
    while let Some(rel) = lower[from..].find("win://sysappid") {
        let after_claim = from + rel + "win://sysappid".len();
        let rest = &sddl_str[after_claim..];
        let trimmed = rest.trim_start();
        if trimmed.len() == rest.len() {
            from = after_claim;
            continue;
        }
        let Some(after_op) = trimmed
            .get(.."contains".len())
            .filter(|op| op.eq_ignore_ascii_case("contains"))
            .map(|_| &trimmed["contains".len()..])
        else {
            from = after_claim;
            continue;
        };
        let after_op_trimmed = after_op.trim_start();
        if after_op_trimmed.len() == after_op.len() {
            from = after_claim;
            continue;
        }
        let Some(quoted) = after_op_trimmed.strip_prefix('"') else {
            from = after_claim;
            continue;
        };
        let Some(end_quote) = quoted.find('"') else {
            return None;
        };
        let family = &quoted[..end_quote];
        if valid_family(family) {
            return Some(family.to_owned());
        }
        from = after_claim;
    }
    None
}

fn extract_sysappid_family_from_sd(blob: *const FWP_BYTE_BLOB) -> Option<String> {
    if blob.is_null() {
        return None;
    }
    let blob = unsafe { &*blob };
    if blob.data.is_null() || blob.size == 0 {
        return None;
    }
    let mut str_ptr: *mut u16 = null_mut();
    let ok = unsafe {
        ConvertSecurityDescriptorToStringSecurityDescriptorW(
            blob.data.cast(),
            1, // SDDL_REVISION_1
            DACL_SECURITY_INFORMATION,
            &mut str_ptr,
            null_mut(),
        )
    };
    if ok == 0 || str_ptr.is_null() {
        return None;
    }
    let _free = LocalAllocation(str_ptr.cast());
    let mut len = 0;
    while unsafe { *str_ptr.add(len) } != 0 {
        len += 1;
    }
    let sddl_str = String::from_utf16(unsafe { std::slice::from_raw_parts(str_ptr, len) }).ok()?;
    extract_sysappid_family_from_sddl(&sddl_str)
}

fn family_from_filter_condition(cond: &FWPM_FILTER_CONDITION0) -> Option<String> {
    let field = guid_value(&cond.fieldKey);
    let is_family_name = field == guid_value(&FAMILY_NAME);
    let is_user_id = field == guid_value(&FWPM_CONDITION_ALE_USER_ID);
    if !is_family_name && !is_user_id {
        return None;
    }
    match cond.conditionValue.r#type {
        FWP_UNICODE_STRING_TYPE if is_family_name => {
            let ptr = unsafe { cond.conditionValue.Anonymous.unicodeString };
            if ptr.is_null() {
                return None;
            }
            let mut len = 0;
            while unsafe { *ptr.add(len) } != 0 {
                len += 1;
            }
            let family = String::from_utf16(unsafe { std::slice::from_raw_parts(ptr, len) }).ok()?;
            valid_family(&family).then_some(family)
        }
        FWP_BYTE_BLOB_TYPE if is_family_name => {
            let family = decode_app_id_blob(unsafe { cond.conditionValue.Anonymous.byteBlob })?;
            valid_family(&family).then_some(family)
        }
        FWP_SECURITY_DESCRIPTOR_TYPE => {
            extract_sysappid_family_from_sd(unsafe { cond.conditionValue.Anonymous.sd })
        }
        _ => None,
    }
}

fn ale_layer_bit(layer_key: &GUID) -> u8 {
    let key = guid_value(layer_key);
    if key == guid_value(&FWPM_LAYER_ALE_AUTH_CONNECT_V4) {
        0b0001
    } else if key == guid_value(&FWPM_LAYER_ALE_AUTH_CONNECT_V6) {
        0b0010
    } else if key == guid_value(&FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4) {
        0b0100
    } else if key == guid_value(&FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6) {
        0b1000
    } else {
        0
    }
}

pub(super) fn verify_receipt_families(expected: &str) -> Result<HashSet<String>, String> {
    let (nonce, count) =
        parse_receipt(expected).ok_or("Недействительный идентификатор правил ChatGPT Desktop")?;
    let layer = guard_sublayer(&current_sid()?);
    let engine = Engine::open(layer, true)?;
    let mut family_layers: HashMap<String, u8> = HashMap::new();
    // Enumerating the machine's filters requires administrator rights. Read
    // exactly this installation's keys. Check the count-bound seal first.
    let keys = [
        (guard_filter_key(nonce, count, true), false),
        (CHATGPT_OWNER, false),
    ]
    .into_iter()
    .chain((0..count).map(|index| (guard_filter_key(nonce, index, false), true)));
    for (key, inspect_family) in keys {
        let mut filter = null_mut();
        check(
            unsafe { FwpmFilterGetByKey0(engine.session.0, &key, &mut filter) },
            "FwpmFilterGetByKey0 (ChatGPT Desktop)",
        )?;
        let installed = unsafe { &*filter };
        let matches = guid_value(&installed.subLayerKey) == guid_value(&layer)
            && installed.flags & (FWPM_FILTER_FLAG_PERSISTENT | FWPM_FILTER_FLAG_DISABLED)
                == FWPM_FILTER_FLAG_PERSISTENT;
        if matches && inspect_family && installed.action.r#type == FWP_ACTION_BLOCK {
            let bit = ale_layer_bit(&installed.layerKey);
            if bit != 0
                && installed.numFilterConditions > 0
                && !installed.filterCondition.is_null()
            {
                let conds = unsafe {
                    std::slice::from_raw_parts(
                        installed.filterCondition,
                        installed.numFilterConditions as usize,
                    )
                };
                for cond in conds {
                    if let Some(family) = family_from_filter_condition(cond) {
                        *family_layers
                            .entry(family.to_ascii_lowercase())
                            .or_default() |= bit;
                    }
                }
            }
        }
        free(filter);
        if !matches {
            return Err("Правило ChatGPT Desktop находится вне защищённого слоя WFP".into());
        }
    }
    Ok(family_layers
        .into_iter()
        .filter(|&(_, mask)| mask == 0b1111)
        .map(|(family, _)| family)
        .collect())
}

pub(super) fn verify_receipt(expected: &str) -> Result<(), String> {
    verify_receipt_families(expected).map(|_| ())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::net::{TcpListener, TcpStream, UdpSocket};
    use std::time::Duration;

    #[test]
    fn private_ipv4_subnets_cover_rfc1918() {
        assert_eq!(
            PRIVATE_IPV4_SUBNETS,
            [
                (0x0A00_0000, 0xFF00_0000),
                (0xAC10_0000, 0xFFF0_0000),
                (0xC0A8_0000, 0xFFFF_0000),
            ]
        );
    }

    struct Fixture(GUID);

    #[test]
    fn family_conditions_cover_family_name_and_ale_user_id_fallback() {
        let mut seen = Vec::new();
        Engine::with_family_conditions(
            "OpenAI.Codex_2p2nqsd0c76g0",
            FamilyField {
                key: FWPM_CONDITION_ALE_USER_ID,
                kind: FWP_TOKEN_ACCESS_INFORMATION_TYPE,
            },
            |cond| {
                seen.push((
                    guid_value(&cond.fieldKey),
                    cond.matchType,
                    cond.conditionValue.r#type,
                ));
                Ok(())
            },
        )
        .unwrap();
        assert_eq!(
            seen,
            vec![(
                guid_value(&FWPM_CONDITION_ALE_USER_ID),
                FWP_MATCH_EQUAL,
                FWP_SECURITY_DESCRIPTOR_TYPE,
            )]
        );

        let err = Engine::with_family_conditions(
            "OpenAI.Codex_2p2nqsd0c76g0",
            FamilyField {
                key: FWPM_CONDITION_ALE_USER_ID,
                kind: FWP_UNICODE_STRING_TYPE,
            },
            |_| Ok(()),
        )
        .unwrap_err();
        assert!(err.contains("неподдерживаемый тип"), "{err}");
    }

    #[test]
    fn family_candidates_includes_ale_user_id_fallback() {
        let engine = Engine::open(SUBLAYER, false).unwrap();
        let candidates = engine.family_candidates().unwrap();
        assert!(
            candidates
                .iter()
                .any(|f| guid_value(&f.key) == guid_value(&FWPM_CONDITION_ALE_USER_ID)),
            "expected ALE_USER_ID fallback candidate"
        );
        let exe = std::env::current_exe().unwrap();
        let resolved = canonical_win32_exe(&exe).unwrap();
        assert!(resolved.is_file());
        assert!(!resolved.to_string_lossy().starts_with(r"\\?\"));
    }

    #[test]
    fn app_id_string_resolves_current_exe() {
        let exe = std::env::current_exe().unwrap();
        let name = exe.file_name().unwrap().to_string_lossy().to_ascii_lowercase();
        let app_id = app_id_string(&exe).unwrap();
        assert!(app_id.starts_with(r"\device\"), "unexpected App ID: {app_id}");
        assert!(!app_id.ends_with('\0'), "trailing NUL in App ID: {app_id}");
        assert!(app_id.ends_with(&name), "expected {name} suffix in {app_id}");
    }

    #[test]
    fn chatgpt_service_sid_error_recommends_reboot() {
        for raw in [
            "IdentityNotMappedException",
            "",
            "CodexSandboxService.OpenAI.Codex has no supported LocalSystem service SID.",
        ] {
            let msg = format_chatgpt_service_sid_error(raw);
            assert!(msg.contains("перезагрузите ПК"), "{raw} => {msg}");
            assert!(msg.contains("PAID"), "{raw} => {msg}");
            assert!(!msg.contains("IdentityNotMappedException"), "{raw} => {msg}");
            assert!(!msg.to_lowercase().contains("платный"), "{raw} => {msg}");
        }
    }

    #[test]
    fn chatgpt_service_sids_handles_missing_family() {
        let sids = chatgpt_service_sids(&["AIUnlocker.NonExistent_0000000000000"]).unwrap();
        assert!(sids.is_empty(), "expected no SIDs, got {sids:?}");
    }

    #[test]
    fn service_sid_sha1_fallback_matches_windows() {
        let script = r#"$serviceName = 'CodexSandboxService.OpenAI.Codex'
$sha = [Security.Cryptography.SHA1CryptoServiceProvider]::new()
try {
    $hash = $sha.ComputeHash([Text.Encoding]::Unicode.GetBytes($serviceName.ToUpperInvariant()))
} finally {
    $sha.Dispose()
}
Write-Output ('S-1-5-80-' + ((0..4 | ForEach-Object { [BitConverter]::ToUInt32($hash, $_ * 4) }) -join '-'))"#;
        let out = crate::utils::powershell_within(script, std::time::Duration::from_secs(15))
            .expect("powershell_within timed out");
        assert!(
            out.status.success(),
            "powershell failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert_eq!(
            String::from_utf8_lossy(&out.stdout).trim(),
            "S-1-5-80-962688170-1743086823-1891847376-3789296431-3491434164"
        );
    }

    #[test]
    fn chatgpt_guards_and_seals_have_disjoint_keys() {
        assert_ne!(
            guid_value(&guard_sublayer("S-1-5-21-9-1000")),
            guid_value(&guard_sublayer("S-1-5-21-9-1001"))
        );
        assert_eq!(parse_receipt(&format!("{:032x}.9", 7)), Some((7, 9)));
        for invalid in [
            "7.9",
            "00000000000000000000000000000007.0",
            "00000000000000000000000000000007.65537",
        ] {
            assert!(parse_receipt(invalid).is_none());
        }
        assert_ne!(
            guid_value(&guard_filter_key(7, 9, true)),
            guid_value(&guard_filter_key(7, 8, true))
        );
        assert_ne!(
            guid_value(&guard_filter_key(7, 9, false)),
            guid_value(&guard_filter_key(7, 9, true))
        );
        assert_ne!(
            guid_value(&guard_filter_key(7, 9, false)),
            guid_value(&guard_filter_key(8, 9, false))
        );
    }

    #[test]
    fn sysappid_sddl_round_trip_extracts_valid_family_and_ignores_service_sid() {
        let family = "OpenAI.Codex_2p2nqsd0c76g0";
        let acl = format!(
            "O:SYG:SYD:(XA;;0x{FWP_ACTRL_MATCH_FILTER:x};;;WD;(WIN://SYSAPPID Contains \"{family}\"))"
        );
        let (sd, size) = sddl(&acl).expect("compile sysappid SDDL");
        let blob = FWP_BYTE_BLOB {
            size,
            data: sd.0.cast(),
        };
        assert_eq!(
            extract_sysappid_family_from_sd(&blob).as_deref(),
            Some(family)
        );

        let svc_acl = format!(
            "O:SYG:SYD:(A;;0x{FWP_ACTRL_MATCH_FILTER:x};;;S-1-5-80-962688170-1743086823-1891847376-3789296431-3491434164)"
        );
        let (svc_sd, svc_size) = sddl(&svc_acl).expect("compile service SID SDDL");
        let svc_blob = FWP_BYTE_BLOB {
            size: svc_size,
            data: svc_sd.0.cast(),
        };
        assert_eq!(extract_sysappid_family_from_sd(&svc_blob), None);

        assert_eq!(
            extract_sysappid_family_from_sddl(
                r#"D:(XA;;0x1;;;WD;(win://sysappid   contains   "bad family!"))"#
            ),
            None
        );
    }

    impl Fixture {
        fn remove(&self) -> Result<(), String> {
            Engine::open(self.0, true)?.remove_sublayer()
        }
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            if let Err(error) = self.remove() {
                eprintln!("WFP fixture cleanup failed: {error}");
            }
        }
    }

    #[test]
    #[ignore = "requires a disposable Windows VM, administrator rights and a Store PowerShell execution alias"]
    fn full_trust_msix_is_blocked_by_its_family_without_an_exe_path_rule() {
        let alias = std::env::var_os("AI_UNLOCKER_WFP_FIXTURE_PWSH")
            .expect("set the full path of a Store PowerShell execution alias in the test VM");
        let family = std::env::var("AI_UNLOCKER_WFP_FIXTURE_FAMILY")
            .expect("set the registered package family of the Store PowerShell fixture");
        let allowed = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let other = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let allowed_port = allowed.local_addr().unwrap().port();
        let other_port = other.local_addr().unwrap().port();
        let probe = |port: u16| {
            std::process::Command::new(&alias)
                .args(["-NoLogo", "-NoProfile", "-NonInteractive", "-Command"])
                .arg(format!("$c=[Net.Sockets.TcpClient]::new(); try {{ $c.Connect('127.0.0.1',{port}); exit 0 }} catch {{ if ($_.Exception.GetBaseException().NativeErrorCode -eq 10013) {{ exit 13 }}; exit 1 }} finally {{ $c.Dispose() }}"))
                .status().unwrap().code()
        };
        assert_eq!(
            probe(other_port),
            Some(0),
            "fixture alias must reach the control listener"
        );

        let layer = GUID::from_u128(0xe4c91905_7c9f_4066_987d_51541fb6ef54);
        let fixture = Fixture(layer);
        fixture.remove().unwrap();
        let engine = Engine::open(layer, true).unwrap();
        engine
            .transaction(|| {
                engine.add_sublayer()?;
                engine.allow_package_family(&family, engine.family_field()?, allowed_port, None)
            })
            .unwrap();
        assert_eq!(probe(allowed_port), Some(0));
        assert_eq!(
            probe(other_port),
            Some(13),
            "exact signed family must match full-trust Winsock traffic"
        );
        TcpStream::connect(other.local_addr().unwrap())
            .expect("unrelated test executable must remain reachable");
        fixture.remove().unwrap();
        assert_eq!(probe(other_port), Some(0));
    }

    #[test]
    #[ignore = "requires administrator rights and a live Windows BFE"]
    fn strict_policy_blocks_unapproved_sockets() {
        let own = AppId::from_path(&std::env::current_exe().unwrap()).unwrap();
        let layer = GUID::from_u128(0x19b588b8_e3af_46c4_9fb9_e46a75a0fb88);
        let fixture = Fixture(layer);
        fixture.remove().unwrap();
        let engine = Engine::open(layer, true).unwrap();
        let allowed = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let ipc = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let ipc_addr = ipc.local_addr().unwrap();
        let other = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let other_v6 = TcpListener::bind(("::1", 0)).unwrap();
        let allowed_addr = allowed.local_addr().unwrap();
        let other_addr = other.local_addr().unwrap();
        let v6_addr = other_v6.local_addr().unwrap();
        let established = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let mut direct = TcpStream::connect(established.local_addr().unwrap()).unwrap();
        let (mut peer, _) = established.accept().unwrap();
        peer.set_read_timeout(Some(Duration::from_millis(500)))
            .unwrap();
        direct.write_all(b"A").unwrap();
        let mut byte = [0];
        peer.read_exact(&mut byte).unwrap();
        assert_eq!(byte, *b"A");
        for addr in [allowed_addr, other_addr, v6_addr] {
            TcpStream::connect_timeout(&addr, Duration::from_secs(2)).unwrap();
        }
        let udp = UdpSocket::bind(allowed_addr).unwrap();
        udp.set_read_timeout(Some(Duration::from_millis(250)))
            .unwrap();

        engine
            .transaction(|| {
                engine.add_sublayer()?;
                engine.allow_only_proxy(
                    own.condition(FWP_MATCH_EQUAL),
                    allowed_addr.port(),
                    Some(ipc_addr.port()),
                    false,
                    false,
                )?;
                let sid = PackageSid::from_name("AIUnlocker.Test_0000000000000")?;
                engine.allow_only_proxy(sid.condition(), allowed_addr.port(), None, false, false)?;
                engine.reserve_listener(&[own], allowed_addr.port())
            })
            .unwrap();
        drop(engine);

        // A send may reach Winsock's local buffer before the old ALE flow is
        // torn down. Verify the peer never receives a post-commit byte.
        let _ = direct.write_all(b"B");
        assert!(
            !matches!(peer.read(&mut byte), Ok(1)),
            "old direct flow delivered after PAID activation"
        );

        TcpStream::connect_timeout(&allowed_addr, Duration::from_secs(2)).unwrap();
        TcpStream::connect_timeout(&ipc_addr, Duration::from_secs(2)).unwrap();
        for addr in [other_addr, v6_addr] {
            let error = TcpStream::connect_timeout(&addr, Duration::from_secs(2)).unwrap_err();
            assert_eq!(error.raw_os_error(), Some(10013), "{addr}: {error}");
        }
        if udp.send_to(b"blocked", allowed_addr).is_ok() {
            assert!(
                udp.recv_from(&mut [0; 16]).is_err(),
                "UDP traversed the PAID port"
            );
        }
        let away = "192.0.2.1:443".parse().unwrap();
        let error = TcpStream::connect_timeout(&away, Duration::from_secs(2)).unwrap_err();
        assert_eq!(error.raw_os_error(), Some(10013), "{away}: {error}");

        drop(allowed);
        assert!(TcpStream::connect_timeout(&allowed_addr, Duration::from_secs(2)).is_err());
        let error = TcpStream::connect_timeout(&other_addr, Duration::from_secs(2)).unwrap_err();
        assert_eq!(
            error.raw_os_error(),
            Some(10013),
            "fallback after proxy loss: {error}"
        );
        TcpListener::bind(allowed_addr).expect("the reserved program can reopen the listener");
        let script = format!(
            "$socket = [Net.Sockets.TcpListener]::new([Net.IPAddress]::Loopback, {}); try {{ $socket.Start(); exit 1 }} catch {{ if ($_.Exception.InnerException.NativeErrorCode -eq 10013) {{ exit 0 }}; throw }}",
            allowed_addr.port()
        );
        assert!(
            crate::utils::powershell(&script).unwrap().status.success(),
            "unrelated process could take the port"
        );

        fixture.remove().unwrap();
        TcpStream::connect_timeout(&other_addr, Duration::from_secs(2)).unwrap();
    }
}
