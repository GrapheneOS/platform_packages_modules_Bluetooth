/*
 * Copyright 2024 The Android Open Source Project
 *
 *  Licensed under the Apache License, Version 2.0 (the "License");
 *  you may not use this file except in compliance with the License.
 *  You may obtain a copy of the License at:
 *
 *  http://www.apache.org/licenses/LICENSE-2.0
 *
 *  Unless required by applicable law or agreed to in writing, software
 *  distributed under the License is distributed on an "AS IS" BASIS,
 *  WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 *  See the License for the specific language governing permissions and
 *  limitations under the License.
 *
 */

#include "stack/mock/mock_stack_security_client_interface.h"

#include "stack/include/security_client_callbacks.h"

namespace {

Octet16 default_octet16{};

struct DefaultMockSecurityClientInterface : public testing::NiceMock<MockSecurityClientInterface> {
  DefaultMockSecurityClientInterface() {
    ON_CALL(*this, BTM_GetDeviceEncRoot).WillByDefault(testing::ReturnRef(default_octet16));
    ON_CALL(*this, BTM_GetDeviceIDRoot).WillByDefault(testing::ReturnRef(default_octet16));
    ON_CALL(*this, BTM_GetDeviceDHK).WillByDefault(testing::ReturnRef(default_octet16));
  }
};

DefaultMockSecurityClientInterface& get_default_mock_security_client_interface() {
  static DefaultMockSecurityClientInterface* instance = []() {
    auto* p = new DefaultMockSecurityClientInterface();
    testing::Mock::AllowLeak(p);
    return p;
  }();
  return *instance;
}

MockSecurityClientInterface* mock_security_client_interface = nullptr;

}  // namespace

// Reset the working btm client interface to the default
void reset_mock_security_client_interface() {
  mock_security_client_interface = &get_default_mock_security_client_interface();
}

// Serve the working mock security interface
const SecurityClientInterface& get_security_client_interface() {
  if (!mock_security_client_interface) {
    mock_security_client_interface = &get_default_mock_security_client_interface();
  }
  return *mock_security_client_interface;
}

void set_security_client_interface(MockSecurityClientInterface& interface) {
  mock_security_client_interface = &interface;
}
