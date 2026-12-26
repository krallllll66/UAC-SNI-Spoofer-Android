use std::ptr::{null, null_mut};

use windows_sys::core::GUID;
use windows_sys::Win32::Foundation::HANDLE;
use windows_sys::Win32::NetworkManagement::WindowsFilteringPlatform::*;

use super::{system_folder, wide};
use crate::protocol::Failure;

const RPC_C_AUTHN_DEFAULT: u32 = 0xffff_ffff;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Condition {
    Port(u16),
    App(Vec<u8>),
    Adapter(u64),
    Loopback,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Rule {
    pub name: &'static str,
    pub conditions: Vec<Condition>,
    pub permit: bool,
    pub weight: u8,
    pub incoming: bool,
}

pub fn rules(adapter: u64, own: Vec<Vec<u8>>, resolver: Option<Vec<u8>>) -> Vec<Rule> {
    let dns = || [Condition::Port(53), Condition::Port(853)];
    let with = |other: Vec<Condition>| dns().into_iter().chain(other).collect::<Vec<_>>();
    let mut rules = vec![
        Rule { name: "DNS inside this PC", conditions: with(vec![Condition::Loopback]), permit: true, weight: 15, incoming: true },
        Rule { name: "DNS in the tunnel", conditions: with(vec![Condition::Adapter(adapter)]), permit: true, weight: 14, incoming: true },
        Rule { name: "no DNS beside the tunnel", conditions: with(vec![]), permit: false, weight: 8, incoming: true },
    ];
    if !own.is_empty() {
        let own = own.into_iter().map(Condition::App).collect();
        rules.push(Rule { name: "DNS of our own programs", conditions: with(own), permit: true, weight: 13, incoming: true });
    }
    if let Some(resolver) = resolver {
        let https = |adapter: Option<u64>| {
            [Condition::App(resolver.clone()), Condition::Port(443)].into_iter().chain(adapter.map(Condition::Adapter)).collect::<Vec<_>>()
        };
        rules.push(Rule { name: "Windows services in the tunnel", conditions: https(Some(adapter)), permit: true, weight: 12, incoming: false });
        rules.push(Rule { name: "no DNS over HTTPS of Windows beside the tunnel", conditions: https(None), permit: false, weight: 7, incoming: false });
    }
    rules
}

pub fn helper_rule(helper: Vec<u8>) -> Rule {
    Rule { name: "DNS of the split", conditions: vec![Condition::Port(53), Condition::App(helper)], permit: true, weight: 13, incoming: true }
}

pub fn resolver() -> Option<Vec<u8>> {
    app_id(&system_folder().join("svchost.exe").to_string_lossy()).ok()
}

pub fn app_id(path: &str) -> Result<Vec<u8>, u32> {
    unsafe {
        let mut blob: *mut FWP_BYTE_BLOB = null_mut();
        let code = FwpmGetAppIdFromFileName0(wide(path).as_ptr(), &mut blob);
        if code != 0 || blob.is_null() {
            return Err(code);
        }
        let id = std::slice::from_raw_parts((*blob).data, (*blob).size as usize).to_vec();
        FwpmFreeMemory0((&mut blob as *mut *mut FWP_BYTE_BLOB).cast());
        Ok(id)
    }
}

pub fn app_text(id: &[u8]) -> String {
    let units: Vec<u16> = id.chunks_exact(2).map(|pair| u16::from_le_bytes([pair[0], pair[1]])).collect();
    String::from_utf16_lossy(&units).trim_end_matches('\0').to_lowercase()
}

pub struct Filters {
    engine: HANDLE,
    layer: GUID,
}

impl Drop for Filters {
    fn drop(&mut self) {
        unsafe { FwpmEngineClose0(self.engine) };
    }
}

fn check(code: u32, what: &str) -> Result<(), Failure> {
    if code == 0 { Ok(()) } else { Err(Failure::windows("filter", code, what)) }
}

impl Filters {
    fn open(dynamic: bool) -> Result<Filters, Failure> {
        unsafe {
            let mut name = wide("UAC SNI Spoofer");
            let mut session: FWPM_SESSION0 = std::mem::zeroed();
            session.displayData.name = name.as_mut_ptr();
            session.flags = if dynamic { FWPM_SESSION_FLAG_DYNAMIC } else { 0 };
            session.txnWaitTimeoutInMSec = 5_000;
            let mut engine: HANDLE = null_mut();
            check(FwpmEngineOpen0(null(), RPC_C_AUTHN_DEFAULT, null(), &session, &mut engine), "opening the filter engine")?;
            let key = u128::from(crate::random()) << 64 | u128::from(crate::random());
            Ok(Filters { engine, layer: GUID::from_u128(key) })
        }
    }

    pub fn is_there() -> Result<(), Failure> {
        Filters::open(false).map(drop)
    }

    pub fn new(rules: &[Rule]) -> Result<Filters, Failure> {
        let filters = Filters::open(true)?;
        unsafe {
            check(FwpmTransactionBegin0(filters.engine, 0), "beginning")?;
            let result = filters.add(rules).and_then(|()| check(FwpmTransactionCommit0(filters.engine), "finishing"));
            if result.is_err() {
                FwpmTransactionAbort0(filters.engine);
            }
            result?;
        }
        Ok(filters)
    }

    unsafe fn add(&self, rules: &[Rule]) -> Result<(), Failure> {
        let mut name = wide("UAC SNI Spoofer");
        let mut sublayer: FWPM_SUBLAYER0 = std::mem::zeroed();
        sublayer.subLayerKey = self.layer;
        sublayer.displayData.name = name.as_mut_ptr();
        sublayer.weight = 0xffff;
        check(FwpmSubLayerAdd0(self.engine, &sublayer, null_mut()), "adding the layer")?;
        for rule in rules {
            for layer in [FWPM_LAYER_ALE_AUTH_CONNECT_V4, FWPM_LAYER_ALE_AUTH_CONNECT_V6] {
                self.add_rule(rule, layer)?;
            }
            for layer in [FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4, FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6].into_iter().filter(|_| rule.incoming) {
                self.add_rule(rule, layer)?;
            }
        }
        Ok(())
    }

    unsafe fn add_rule(&self, rule: &Rule, layer: GUID) -> Result<(), Failure> {
        let mut numbers: Vec<u64> = rule.conditions.iter().map(|condition| if let Condition::Adapter(luid) = condition { *luid } else { 0 }).collect();
        let mut blobs: Vec<FWP_BYTE_BLOB> = rule
            .conditions
            .iter()
            .map(|condition| match condition {
                Condition::App(id) => FWP_BYTE_BLOB { size: id.len() as u32, data: id.as_ptr().cast_mut() },
                _ => FWP_BYTE_BLOB { size: 0, data: null_mut() },
            })
            .collect();
        let mut conditions = Vec::with_capacity(rule.conditions.len());
        for (index, condition) in rule.conditions.iter().enumerate() {
            let mut entry: FWPM_FILTER_CONDITION0 = std::mem::zeroed();
            entry.matchType = FWP_MATCH_EQUAL;
            match condition {
                Condition::Port(port) => {
                    entry.fieldKey = FWPM_CONDITION_IP_REMOTE_PORT;
                    entry.conditionValue.r#type = FWP_UINT16;
                    entry.conditionValue.Anonymous.uint16 = *port;
                }
                Condition::App(_) => {
                    entry.fieldKey = FWPM_CONDITION_ALE_APP_ID;
                    entry.conditionValue.r#type = FWP_BYTE_BLOB_TYPE;
                    entry.conditionValue.Anonymous.byteBlob = blobs.as_mut_ptr().add(index);
                }
                Condition::Adapter(_) => {
                    entry.fieldKey = FWPM_CONDITION_IP_LOCAL_INTERFACE;
                    entry.conditionValue.r#type = FWP_UINT64;
                    entry.conditionValue.Anonymous.uint64 = numbers.as_mut_ptr().add(index);
                }
                Condition::Loopback => {
                    entry.fieldKey = FWPM_CONDITION_FLAGS;
                    entry.matchType = FWP_MATCH_FLAGS_ALL_SET;
                    entry.conditionValue.r#type = FWP_UINT32;
                    entry.conditionValue.Anonymous.uint32 = FWP_CONDITION_FLAG_IS_LOOPBACK;
                }
            }
            conditions.push(entry);
        }
        let mut name = wide(rule.name);
        let mut filter: FWPM_FILTER0 = std::mem::zeroed();
        filter.displayData.name = name.as_mut_ptr();
        filter.layerKey = layer;
        filter.subLayerKey = self.layer;
        filter.weight.r#type = FWP_UINT8;
        filter.weight.Anonymous.uint8 = rule.weight;
        filter.numFilterConditions = conditions.len() as u32;
        filter.filterCondition = conditions.as_mut_ptr();
        filter.action.r#type = if rule.permit { FWP_ACTION_PERMIT } else { FWP_ACTION_BLOCK };
        filter.flags = if rule.permit { FWPM_FILTER_FLAG_NONE } else { FWPM_FILTER_FLAG_CLEAR_ACTION_RIGHT };
        check(FwpmFilterAdd0(self.engine, &filter, null_mut(), null_mut()), rule.name)
    }
}