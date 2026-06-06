//! Shim to provide more structured access to sysprops from Rust.

#[cxx::bridge(namespace = bluetooth::topshim::rust)]
mod ffi {
    unsafe extern "C++" {
        include!("topshim/sysprop/sysprop_shim.h");
        fn get_system_property_int32(property_name: &String, default_value: i32) -> i32;
        fn get_system_property_bool(property_name: &String, default_value: bool) -> bool;
    }
}

/// List of properties accessible to Rust. Add new ones here as they become
/// necessary.
pub enum PropertyI32 {
    // bluetooth.core.le
    LeInquiryScanInterval,
    LeInquiryScanWindow,
    LeAdvMonScanInterval,
    LeAdvMonScanWindow,

    // bluetooth.device_id
    ProductId,
    ProductVersion,
    VendorId,
    VendorIdSource,
}

impl From<PropertyI32> for (&str, i32) {
    /// Convert the property into the property key name and a default value.
    fn from(val: PropertyI32) -> Self {
        match val {
            // Inquiry scan interval = N * 0.625 ms; value of 36 = 22.5ms
            PropertyI32::LeInquiryScanInterval => ("bluetooth.core.le.inquiry_scan_interval", 36),

            //Inquiry scan window = N * 0.625 ms; value of 18 = 11.25ms
            PropertyI32::LeInquiryScanWindow => ("bluetooth.core.le.inquiry_scan_window", 18),

            // Adv Mon scan interval = N * 0.625 ms; value of 40 = 25ms
            PropertyI32::LeAdvMonScanInterval => ("bluetooth.core.le.adv_mon_scan_interval", 40),

            // Adv Mon scan window = N * 0.625 ms; value of 20 = 12.5ms
            PropertyI32::LeAdvMonScanWindow => ("bluetooth.core.le.adv_mon_scan_window", 20),

            PropertyI32::ProductId => ("bluetooth.device_id.product_id", 0),
            PropertyI32::ProductVersion => ("bluetooth.device_id.product_version", 0),

            // Vendor ID defaults to Google (0xE0)
            PropertyI32::VendorId => ("bluetooth.device_id.vendor_id", 0xE0),

            // Vendor ID source defaults to Bluetooth Sig (0x1)
            PropertyI32::VendorIdSource => ("bluetooth.device_id.vendor_id_source", 0x1),
        }
    }
}

/// Get the u32 value for a system property.
pub fn get_i32(prop: PropertyI32) -> i32 {
    let (key, default_value): (&str, i32) = prop.into();
    ffi::get_system_property_int32(&key.into(), default_value)
}

/// List of properties accessible to Rust. Add new ones here as they become
/// necessary.
pub enum PropertyBool {
    // bluetooth.core.le
    LeAdvMonRtlQuirk,
    LeAdvMonQcaQuirk,

    // bluetooth.core.gap
    LePrivacyEnabled,
    LePrivacyOwnAddressTypeEnabled,

    // bluetooth.le_audio
    LeAudioEnableLeAudioOnly,
}

impl From<PropertyBool> for (&str, bool) {
    /// Convert the property into the property key name and a default value.
    fn from(val: PropertyBool) -> Self {
        match val {
            PropertyBool::LeAdvMonRtlQuirk => ("bluetooth.core.le.adv_mon_rtl_quirk", false),
            PropertyBool::LeAdvMonQcaQuirk => ("bluetooth.core.le.adv_mon_qca_quirk", false),
            PropertyBool::LeAudioEnableLeAudioOnly => {
                ("bluetooth.le_audio.enable_le_audio_only", false)
            }
            PropertyBool::LePrivacyEnabled => ("bluetooth.core.gap.le.privacy.enabled", false),
            PropertyBool::LePrivacyOwnAddressTypeEnabled => {
                ("bluetooth.core.gap.le.privacy.own_address_type.enabled", false)
            }
        }
    }
}

/// Get the boolean value for a system property.
pub fn get_bool(prop: PropertyBool) -> bool {
    let (key, default_value): (&str, bool) = prop.into();
    ffi::get_system_property_bool(&key.into(), default_value)
}
