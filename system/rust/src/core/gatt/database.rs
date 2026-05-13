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

//! Implementation of a GATT database.

use std::ops::Deref;

use crate::core::gatt;

/// Generic cache for GATT database elements.
pub struct Cache<T> {
    inner: Vec<T>,
}

impl<T> Cache<T> {
    /// Create an empty cache.
    pub fn empty() -> Self {
        Self { inner: vec![] }
    }
}

impl<T> FromIterator<T> for Cache<T> {
    fn from_iter<I: IntoIterator<Item = T>>(iter: I) -> Self {
        Self { inner: Vec::from_iter(iter) }
    }
}

impl<T> Deref for Cache<T> {
    type Target = Vec<T>;

    fn deref(&self) -> &Self::Target {
        &self.inner
    }
}

impl<T> Cache<T> {
    /// Add an entry to the cache.
    pub fn push(&mut self, elt: T) {
        self.inner.push(elt)
    }

    /// Get a mutable reference to the last entry added to the cache.
    pub fn last_mut(&mut self) -> Option<&mut T> {
        self.inner.last_mut()
    }
}

/// Store discovered GATT database elements.
pub struct Database {
    /// Discovered primary services.
    pub primary_services: Cache<Service>,
    /// Discovered secondary services.
    pub secondary_services: Cache<Service>,
}

/// GATT service type.
pub enum ServiceType {
    /// Primary service.
    Primary,
    /// Secondary service.
    Secondary,
}

impl FromIterator<(ServiceType, Service)> for Database {
    fn from_iter<I: IntoIterator<Item = (ServiceType, Service)>>(iter: I) -> Self {
        let mut db = Self::empty();
        for (service_type, service) in iter {
            match service_type {
                ServiceType::Primary => &mut db.primary_services.inner,
                ServiceType::Secondary => &mut db.secondary_services.inner,
            }
            .push(service)
        }
        db
    }
}

impl Database {
    /// Create an empty database.
    pub fn empty() -> Self {
        Self { primary_services: Cache::empty(), secondary_services: Cache::empty() }
    }

    /// Iterate over discovered primary and secondary services.
    pub fn iter_services(&self) -> impl Iterator<Item = (ServiceType, &Service)> {
        self.primary_services
            .iter()
            .map(|service| (ServiceType::Primary, service))
            .chain(self.secondary_services.iter().map(|service| (ServiceType::Secondary, service)))
    }

    /// Look up a discovered service by its attribute handle.
    pub fn find_service(&self, attribute_handle: super::AttributeHandle) -> Option<&Service> {
        self.iter_services()
            .find(|(_, s)| s.inner.attribute_handle == attribute_handle)
            .map(|(_, s)| s)
    }

    /// Look up a discovered characteristic by its attribute handle.
    pub fn find_characteristic(
        &self,
        attribute_handle: super::AttributeHandle,
    ) -> Option<&Characteristic> {
        self.iter_services()
            .find(|(_, s)| {
                s.inner.attribute_handle >= attribute_handle
                    && attribute_handle <= s.end_group_handle
            })
            .and_then(|(_, s)| {
                s.characteristics.iter().find(|c| c.attribute_handle == attribute_handle)
            })
    }
}

impl std::fmt::Debug for Database {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::result::Result<(), std::fmt::Error> {
        write!(
            out,
            "Database {{ primary_services: [_; {}], secondary_services: [_; {}] }}",
            self.primary_services.inner.len(),
            self.secondary_services.inner.len()
        )
    }
}

/// Discovered GATT service.
pub struct Service {
    inner: gatt::Service,
    /// Cache of discovered included services.
    pub included_services: Cache<gatt::Include>,
    /// Cache of discovered characteristics.
    pub characteristics: Cache<Characteristic>,
}

impl From<gatt::Service> for Service {
    fn from(inner: gatt::Service) -> Self {
        Self { inner, characteristics: Cache::empty(), included_services: Cache::empty() }
    }
}

impl Deref for Service {
    type Target = gatt::Service;

    fn deref(&self) -> &Self::Target {
        &self.inner
    }
}

/// Discovered GATT characteristic.
pub struct Characteristic {
    inner: gatt::Characteristic,
    /// Cache of discovered descriptors.
    pub descriptors: Cache<Descriptor>,
}

impl From<gatt::Characteristic> for Characteristic {
    fn from(inner: gatt::Characteristic) -> Self {
        Self { inner, descriptors: Cache::empty() }
    }
}

impl Deref for Characteristic {
    type Target = gatt::Characteristic;

    fn deref(&self) -> &Self::Target {
        &self.inner
    }
}

impl Characteristic {
    /// Update the end handle as the max value of the current end handle
    /// and the input handle.
    pub fn update_end_handle(&mut self, handle: gatt::AttributeHandle) {
        self.inner.end_handle.0 = std::cmp::max(self.inner.end_handle.0, handle.0)
    }
}

/// Discovered GATT descriptor.
pub struct Descriptor {
    inner: gatt::Descriptor,
}

impl From<gatt::Descriptor> for Descriptor {
    fn from(inner: gatt::Descriptor) -> Self {
        Self { inner }
    }
}

impl Deref for Descriptor {
    type Target = gatt::Descriptor;

    fn deref(&self) -> &Self::Target {
        &self.inner
    }
}
