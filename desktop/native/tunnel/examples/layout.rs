use std::mem::{offset_of, size_of};
use windows_sys::Win32::NetworkManagement::IpHelper::*;
use windows_sys::Win32::NetworkManagement::WindowsFilteringPlatform::*;
use windows_sys::Win32::System::JobObjects::JOBOBJECT_EXTENDED_LIMIT_INFORMATION;
use windows_sys::Win32::System::IO::OVERLAPPED;
use windows_sys::Win32::UI::Shell::SHELLEXECUTEINFOW;

macro_rules! sizes { ($($t:ident)*) => { $(println!("{} {}", stringify!($t), size_of::<$t>());)* } }
macro_rules! places { ($($t:ident $f:ident)*) => { $(println!("{}.{} {}", stringify!($t), stringify!($f), offset_of!($t, $f));)* } }

fn main() {
    sizes!(MIB_IPFORWARD_ROW2 MIB_IPFORWARD_TABLE2 MIB_IPINTERFACE_ROW MIB_UNICASTIPADDRESS_ROW MIB_IF_ROW2 DNS_INTERFACE_SETTINGS IP_ADAPTER_ADDRESSES_LH
        FWPM_FILTER0 FWPM_SUBLAYER0 FWPM_SESSION0 FWPM_FILTER_CONDITION0 FWP_BYTE_BLOB JOBOBJECT_EXTENDED_LIMIT_INFORMATION OVERLAPPED SHELLEXECUTEINFOW);
    places!(MIB_IPFORWARD_ROW2 DestinationPrefix MIB_IPFORWARD_ROW2 NextHop MIB_IPFORWARD_ROW2 Metric MIB_IPFORWARD_ROW2 Protocol MIB_IPFORWARD_TABLE2 Table
        MIB_IPINTERFACE_ROW UseAutomaticMetric MIB_IPINTERFACE_ROW RouterDiscoveryBehavior MIB_IPINTERFACE_ROW DadTransmits MIB_IPINTERFACE_ROW SitePrefixLength
        MIB_IPINTERFACE_ROW Metric MIB_IPINTERFACE_ROW NlMtu MIB_UNICASTIPADDRESS_ROW InterfaceLuid MIB_UNICASTIPADDRESS_ROW OnLinkPrefixLength MIB_UNICASTIPADDRESS_ROW DadState
        MIB_IF_ROW2 OperStatus DNS_INTERFACE_SETTINGS Flags DNS_INTERFACE_SETTINGS NameServer DNS_INTERFACE_SETTINGS RegistrationEnabled
        FWPM_FILTER0 layerKey FWPM_FILTER0 subLayerKey FWPM_FILTER0 weight FWPM_FILTER0 numFilterConditions FWPM_FILTER0 filterCondition FWPM_FILTER0 action
        FWPM_SUBLAYER0 weight FWPM_SESSION0 flags FWPM_SESSION0 txnWaitTimeoutInMSec FWPM_FILTER_CONDITION0 matchType FWPM_FILTER_CONDITION0 conditionValue
        SHELLEXECUTEINFOW nShow SHELLEXECUTEINFOW hProcess);
}
