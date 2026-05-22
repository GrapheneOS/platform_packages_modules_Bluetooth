#[cxx::bridge(namespace = bluetooth::topshim::rust)]
mod ffi {
    unsafe extern "C++" {
        include!("bluetooth/types/address.h");
        #[namespace = ""]
        type RawAddress = crate::btif::RawAddress;
    }

    unsafe extern "C++" {
        include!("topshim/controller/controller_shim.h");

        type ControllerIntf;

        fn GetControllerInterface() -> UniquePtr<ControllerIntf>;
        fn get_ble_supported_states(self: &ControllerIntf) -> u64;
        fn get_ble_local_supported_features(self: &ControllerIntf) -> u64;
    }
}

pub struct Controller {
    internal: cxx::UniquePtr<ffi::ControllerIntf>,
}

unsafe impl Send for Controller {}

impl Controller {
    pub fn new() -> Controller {
        let intf = ffi::GetControllerInterface();
        Controller { internal: intf }
    }

    pub fn get_ble_supported_states(&mut self) -> u64 {
        self.internal.get_ble_supported_states()
    }

    pub fn get_ble_local_supported_features(&mut self) -> u64 {
        self.internal.get_ble_local_supported_features()
    }
}

impl Default for Controller {
    fn default() -> Self {
        Self::new()
    }
}
