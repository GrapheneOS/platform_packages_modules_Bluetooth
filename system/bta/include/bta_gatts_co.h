/*
 * Copyright 2025 The Android Open Source Project
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

#pragma once

#include <bluetooth/types/address.h>

#include "stack/include/gatt_api.h"

void btif_gatts_add_bonded_dev_from_nv(const RawAddress& bda);

bool bta_gatts_co_srv_chg_read_num_clients(uint8_t* p_num_clients);
bool bta_gatts_co_srv_chg_read_client(uint8_t index, tGATTS_SRV_CHG* p_srv_chg);
void bta_gatts_co_srv_chg_update_client(const tGATTS_SRV_CHG& srv_chg);
void bta_gatts_co_srv_chg_remove_client(const RawAddress& bda);
