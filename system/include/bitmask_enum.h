/*
 * Copyright (C) 2026 The Android Open Source Project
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

#include <type_traits>
#include <utility>

template <typename E>
struct is_bitmask_enum : std::false_type {};

template <typename E>
  requires is_bitmask_enum<E>::value
constexpr E operator|(E lhs, E rhs) noexcept {
  return static_cast<E>(std::to_underlying(lhs) | std::to_underlying(rhs));
}

template <typename E>
  requires is_bitmask_enum<E>::value
constexpr E operator&(E lhs, E rhs) noexcept {
  return static_cast<E>(std::to_underlying(lhs) & std::to_underlying(rhs));
}

template <typename E>
  requires is_bitmask_enum<E>::value
constexpr E operator^(E lhs, E rhs) noexcept {
  return static_cast<E>(std::to_underlying(lhs) ^ std::to_underlying(rhs));
}

template <typename E>
  requires is_bitmask_enum<E>::value
constexpr E operator~(E rhs) noexcept {
  return static_cast<E>(~std::to_underlying(rhs));
}

template <typename E>
  requires is_bitmask_enum<E>::value
constexpr E& operator|=(E& lhs, E rhs) noexcept {
  lhs = lhs | rhs;
  return lhs;
}

template <typename E>
  requires is_bitmask_enum<E>::value
constexpr E& operator&=(E& lhs, E rhs) noexcept {
  lhs = lhs & rhs;
  return lhs;
}

template <typename E>
  requires is_bitmask_enum<E>::value
constexpr E& operator^=(E& lhs, E rhs) noexcept {
  lhs = lhs ^ rhs;
  return lhs;
}
