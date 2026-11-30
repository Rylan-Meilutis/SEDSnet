//! no_std runtime overlay: lock-free node lists layered over the flash catalog.

use super::*;

#[cfg(not(feature = "std"))]
unsafe extern "C" {
    pub(super) fn telemetry_lock();
    pub(super) fn telemetry_unlock();
}

#[cfg(not(feature = "std"))]
pub(super) fn embedded_overlay_endpoint(id: DataEndpoint) -> Option<EndpointDefinition> {
    let mut node = EMBEDDED_ENDPOINT_HEAD.load(Ordering::Acquire);
    while !node.is_null() {
        // SAFETY: published nodes and their referenced fields are immutable
        // and intentionally live until reboot.
        let current = unsafe { &*node };
        if current.def.id == id
            && endpoint_visible_at(current.def, EMBEDDED_ENDPOINT_HEAD.load(Ordering::Acquire))
        {
            return Some(current.def);
        }
        node = current.next;
    }
    None
}

/// Effective definition of `id`: the runtime overlay first, then flash.
///
/// Every lookup used to walk the whole overlay list (twice, for visibility),
/// and a forwarded frame looks types up about ten times. A node that learned
/// many peer types through discovery paid that on every frame. Resolved
/// definitions are now cached per schema generation. Both overlay nodes and
/// flash definitions are immutable and `'static`, so a cached pointer stays
/// valid; any overlay change advances the generation and retires the cache.
#[cfg(not(feature = "std"))]
pub(super) fn embedded_type_definition(id: DataType) -> Option<&'static DataTypeDefinition> {
    let generation = schema_generation();
    if let Some(hit) = embedded_type_cache::lookup(id, generation) {
        return Some(hit);
    }
    let found = embedded_overlay_type(id).or_else(|| compiled_type_definition(id));
    if let Some(definition) = found {
        embedded_type_cache::store(id, generation, definition);
    }
    found
}

#[cfg(not(feature = "std"))]
mod embedded_type_cache {
    use super::{DataType, DataTypeDefinition};
    use alloc::vec::Vec;
    use core::cell::UnsafeCell;
    use core::sync::atomic::{AtomicBool, Ordering};

    const SLOTS: usize = 8;

    #[derive(Clone, Copy)]
    struct Slot {
        generation: u32,
        definition: Option<&'static DataTypeDefinition>,
    }

    // Heap-allocated on first use; taken with a try-lock. A busy cache (an
    // interrupt preempting a holder) or a failed allocation falls back to the
    // uncached lookup. Targets without compare-and-swap never cache.
    struct Shared {
        busy: AtomicBool,
        slots: UnsafeCell<Vec<Slot>>,
    }
    // SAFETY: `slots` is only accessed while `busy` is held.
    unsafe impl Sync for Shared {}

    static SHARED: Shared = Shared {
        busy: AtomicBool::new(false),
        slots: UnsafeCell::new(Vec::new()),
    };

    #[cfg(target_has_atomic = "8")]
    fn with<R>(f: impl FnOnce(&mut [Slot]) -> R) -> Option<R> {
        SHARED
            .busy
            .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
            .ok()?;
        // SAFETY: the try-lock above grants exclusive access.
        let slots = unsafe { &mut *SHARED.slots.get() };
        if slots.is_empty() && slots.try_reserve_exact(SLOTS).is_ok() {
            slots.resize(
                SLOTS,
                Slot {
                    generation: 0,
                    definition: None,
                },
            );
        }
        let result = (!slots.is_empty()).then(|| f(slots));
        SHARED.busy.store(false, Ordering::Release);
        result
    }

    #[cfg(not(target_has_atomic = "8"))]
    fn with<R>(_f: impl FnOnce(&mut [Slot]) -> R) -> Option<R> {
        None
    }

    pub(super) fn lookup(id: DataType, generation: u32) -> Option<&'static DataTypeDefinition> {
        with(|slots| {
            let slot = slots[id.0 as usize % SLOTS];
            slot.definition
                .filter(|def| slot.generation == generation && def.id == id)
        })
        .flatten()
    }

    pub(super) fn store(id: DataType, generation: u32, definition: &'static DataTypeDefinition) {
        let _ = with(|slots| {
            slots[id.0 as usize % SLOTS] = Slot {
                generation,
                definition: Some(definition),
            };
        });
    }
}

#[cfg(not(feature = "std"))]
fn embedded_overlay_type(id: DataType) -> Option<&'static DataTypeDefinition> {
    let mut node = EMBEDDED_TYPE_HEAD.load(Ordering::Acquire);
    while !node.is_null() {
        // SAFETY: published nodes and their referenced fields are immutable
        // and intentionally live until reboot.
        let current = unsafe { &*node };
        if current.def.id == id
            && type_visible_at(&current.def, EMBEDDED_TYPE_HEAD.load(Ordering::Acquire))
        {
            return Some(&current.def);
        }
        node = current.next;
    }
    None
}

#[cfg(not(feature = "std"))]
pub(super) fn embedded_overlay_endpoint_by_name(name: &str) -> Option<EndpointDefinition> {
    let mut node = EMBEDDED_ENDPOINT_HEAD.load(Ordering::Acquire);
    while !node.is_null() {
        let current = unsafe { &*node };
        if current.def.name == name
            && endpoint_visible_at(current.def, EMBEDDED_ENDPOINT_HEAD.load(Ordering::Acquire))
        {
            return Some(current.def);
        }
        node = current.next;
    }
    None
}

#[cfg(not(feature = "std"))]
pub(super) fn embedded_overlay_type_by_name(name: &str) -> Option<DataTypeDefinition> {
    let mut node = EMBEDDED_TYPE_HEAD.load(Ordering::Acquire);
    while !node.is_null() {
        let current = unsafe { &*node };
        if current.def.name == name
            && type_visible_at(&current.def, EMBEDDED_TYPE_HEAD.load(Ordering::Acquire))
        {
            return Some(current.def);
        }
        node = current.next;
    }
    None
}

#[cfg(not(feature = "std"))]
pub(super) fn embedded_endpoint_name_exists(name: &str) -> bool {
    DataEndpoint::try_named(name).is_some()
}

#[cfg(not(feature = "std"))]
pub(super) fn embedded_type_name_exists(name: &str) -> bool {
    DataType::try_named(name).is_some()
}

#[cfg(not(feature = "std"))]
pub(super) fn endpoint_visible_at(
    def: EndpointDefinition,
    mut head: *mut EmbeddedEndpointNode,
) -> bool {
    while !head.is_null() {
        let current = unsafe { &*head };
        if current.def.id == def.id || current.def.name == def.name {
            return current.def == def;
        }
        head = current.next;
    }
    true
}
#[cfg(not(feature = "std"))]
pub(super) fn type_visible_at(def: &DataTypeDefinition, mut head: *mut EmbeddedTypeNode) -> bool {
    while !head.is_null() {
        let current = unsafe { &*head };
        if current.def.id == def.id || current.def.name == def.name {
            return &current.def == def;
        }
        head = current.next;
    }
    true
}

#[cfg(not(feature = "std"))]
pub(super) fn own_embedded_endpoint(def: EndpointDefinition) -> OwnedEndpointDefinition {
    OwnedEndpointDefinition {
        id: def.id,
        name: def.name.to_string(),
        description: def.description.to_string(),
        link_local_only: def.link_local_only,
    }
}

#[cfg(not(feature = "std"))]
pub(super) fn own_embedded_type(def: DataTypeDefinition) -> OwnedDataTypeDefinition {
    OwnedDataTypeDefinition {
        id: def.id,
        name: def.name.to_string(),
        description: def.description.to_string(),
        element: def.element,
        endpoints: def.endpoints.to_vec(),
        reliable: def.reliable,
        priority: def.priority,
        e2e_encryption: def.e2e_encryption,
    }
}

#[cfg(not(feature = "std"))]
pub(super) fn effective_embedded_schema() -> OwnedRuntimeSchemaSnapshot {
    let endpoint_head = EMBEDDED_ENDPOINT_HEAD.load(Ordering::Acquire);
    let type_head = EMBEDDED_TYPE_HEAD.load(Ordering::Acquire);
    let mut endpoints = Vec::new();
    for def in embedded_static_endpoints() {
        if endpoint_visible_at(def, endpoint_head) {
            endpoints.push(own_embedded_endpoint(def));
        }
    }
    let mut node = endpoint_head;
    while !node.is_null() {
        let current = unsafe { &*node };
        if endpoint_visible_at(current.def, endpoint_head) {
            endpoints.push(own_embedded_endpoint(current.def));
        }
        node = current.next;
    }
    let mut types = Vec::new();
    for def in embedded_static_data_types() {
        if type_visible_at(&def, type_head) {
            types.push(own_embedded_type(def));
        }
    }
    let mut node = type_head;
    while !node.is_null() {
        let current = unsafe { &*node };
        if type_visible_at(&current.def, type_head) {
            types.push(own_embedded_type(current.def));
        }
        node = current.next;
    }
    OwnedRuntimeSchemaSnapshot { endpoints, types }
}

#[cfg(not(feature = "std"))]
pub(crate) fn encode_embedded_schema_payload() -> TelemetryResult<Arc<[u8]>> {
    struct SchemaWriter<'a> {
        bytes: Option<&'a mut [core::mem::MaybeUninit<u8>]>,
        len: usize,
    }
    impl SchemaWriter<'_> {
        fn extend_from_slice(&mut self, values: &[u8]) {
            let end = self
                .len
                .checked_add(values.len())
                .expect("schema length overflow");
            if let Some(bytes) = &mut self.bytes {
                for (slot, value) in bytes[self.len..end].iter_mut().zip(values) {
                    slot.write(*value);
                }
            }
            self.len = end;
        }
        fn push(&mut self, value: u8) {
            self.extend_from_slice(&[value]);
        }
    }
    fn push_string(payload: &mut SchemaWriter<'_>, value: &str) {
        payload.extend_from_slice(&(value.len() as u32).to_le_bytes());
        payload.extend_from_slice(value.as_bytes());
    }

    fn push_endpoint(payload: &mut SchemaWriter<'_>, def: EndpointDefinition) {
        payload.extend_from_slice(&def.id.0.to_le_bytes());
        payload.push(def.link_local_only as u8);
        push_string(payload, def.name);
        push_string(payload, "");
    }

    fn push_type(payload: &mut SchemaWriter<'_>, def: DataTypeDefinition) {
        payload.extend_from_slice(&def.id.0.to_le_bytes());
        push_string(payload, def.name);
        push_string(payload, "");
        match def.element {
            MessageElement::Static(count, data_type, class) => {
                payload.push(0);
                payload.extend_from_slice(&(count as u32).to_le_bytes());
                payload.push(message_data_type_code(data_type));
                payload.push(message_class_code(class));
            }
            MessageElement::Dynamic(data_type, class) => {
                payload.push(1);
                payload.extend_from_slice(&0u32.to_le_bytes());
                payload.push(message_data_type_code(data_type));
                payload.push(message_class_code(class));
            }
        }
        payload.push(reliable_code(def.reliable));
        payload.push(def.priority);
        payload.push(e2e_encryption_policy_code(def.e2e_encryption));
        payload.extend_from_slice(&(def.endpoints.len() as u32).to_le_bytes());
        for endpoint in def.endpoints {
            payload.extend_from_slice(&endpoint.0.to_le_bytes());
        }
    }

    let endpoint_head = EMBEDDED_ENDPOINT_HEAD.load(Ordering::Acquire);
    let type_head = EMBEDDED_TYPE_HEAD.load(Ordering::Acquire);
    let endpoints = |visit: &mut dyn FnMut(EndpointDefinition)| {
        for def in EMBEDDED_BUILTIN_ENDPOINTS
            .iter()
            .chain(EMBEDDED_SCHEMA_ENDPOINTS.iter())
        {
            if endpoint_visible_at(*def, endpoint_head) {
                visit(*def);
            }
        }
        let mut node = endpoint_head;
        while !node.is_null() {
            let current = unsafe { &*node };
            if endpoint_visible_at(current.def, endpoint_head) {
                visit(current.def);
            }
            node = current.next;
        }
    };
    let types = |visit: &mut dyn FnMut(DataTypeDefinition)| {
        for def in EMBEDDED_BUILTIN_TYPES
            .iter()
            .chain(EMBEDDED_SCHEMA_TYPES.iter())
        {
            if type_visible_at(def, type_head) {
                visit(*def);
            }
        }
        let mut node = type_head;
        while !node.is_null() {
            let current = unsafe { &*node };
            if type_visible_at(&current.def, type_head) {
                visit(current.def);
            }
            node = current.next;
        }
    };
    let mut endpoint_count = 0u32;
    endpoints(&mut |_| endpoint_count += 1);
    let mut type_count = 0u32;
    types(&mut |_| type_count += 1);
    let encode = |payload: &mut SchemaWriter<'_>| {
        payload.extend_from_slice(&3u32.to_le_bytes());
        payload.extend_from_slice(&endpoint_count.to_le_bytes());
        endpoints(&mut |def| push_endpoint(payload, def));
        payload.extend_from_slice(&type_count.to_le_bytes());
        types(&mut |def| push_type(payload, def));
    };
    let mut count = SchemaWriter {
        bytes: None,
        len: 0,
    };
    encode(&mut count);
    crate::memory_admission::check(count.len.saturating_add(512), count.len.saturating_add(32))?;
    let mut payload = Arc::<[u8]>::new_uninit_slice(count.len);
    let bytes = Arc::get_mut(&mut payload).unwrap();
    let mut writer = SchemaWriter {
        bytes: Some(bytes),
        len: 0,
    };
    encode(&mut writer);
    assert_eq!(writer.len, count.len);
    // SAFETY: the writer initialized every byte of the counted allocation.
    Ok(unsafe { payload.assume_init() })
}

#[cfg(not(feature = "std"))]
fn materialize_embedded_endpoint(def: OwnedEndpointDefinition) -> EndpointDefinition {
    EndpointDefinition {
        id: def.id,
        name: Box::leak(def.name.into_boxed_str()),
        description: Box::leak(def.description.into_boxed_str()),
        link_local_only: def.link_local_only,
    }
}

#[cfg(not(feature = "std"))]
fn materialize_embedded_type(def: OwnedDataTypeDefinition) -> DataTypeDefinition {
    DataTypeDefinition {
        id: def.id,
        name: Box::leak(def.name.into_boxed_str()),
        description: Box::leak(def.description.into_boxed_str()),
        element: def.element,
        endpoints: Box::leak(def.endpoints.into_boxed_slice()),
        reliable: def.reliable,
        priority: def.priority,
        e2e_encryption: def.e2e_encryption,
    }
}

#[cfg(not(feature = "std"))]
pub(super) fn embedded_endpoint_allocation_cost(def: &OwnedEndpointDefinition) -> usize {
    size_of::<EmbeddedEndpointNode>()
        .saturating_add(def.name.len())
        .saturating_add(def.description.len())
}

#[cfg(not(feature = "std"))]
pub(super) fn embedded_type_allocation_cost(def: &OwnedDataTypeDefinition) -> usize {
    size_of::<EmbeddedTypeNode>()
        .saturating_add(def.name.len())
        .saturating_add(def.description.len())
        .saturating_add(
            def.endpoints
                .len()
                .saturating_mul(size_of::<DataEndpoint>()),
        )
}

// Reserved definitions are dense by protocol identity. Keep this invariant
// checked at compile time so normal application IDs never scan the control list.
#[cfg(not(feature = "std"))]
const _: () = {
    let mut i = 0;
    while i < EMBEDDED_BUILTIN_TYPES.len() {
        assert!(EMBEDDED_BUILTIN_TYPES[i].id.0 == i as u32);
        i += 1;
    }
};

// Runtime and generated schemas use the same name-based wire identities.
// A schema subset or reordered file cannot change another definition's ID.
#[cfg(not(feature = "std"))]
#[inline(never)]
fn compiled_type_definition(id: DataType) -> Option<&'static DataTypeDefinition> {
    // Cache only immutable flash definitions. The ID lives in the pointed-to
    // definition, so concurrent replacement of a slot cannot mismatch key/value.
    // Every hit still checks the current overlay: schema updates and name/ID
    // shadowing retain exactly the uncached behavior. No allocation is retained.
    static CACHE: [AtomicPtr<DataTypeDefinition>; 4] =
        [const { AtomicPtr::new(core::ptr::null_mut()) }; 4];
    let slot = &CACHE[id.0 as usize & 3];
    let cached = slot.load(Ordering::Acquire);
    let definition = if !cached.is_null() && unsafe { (*cached).id == id } {
        // SAFETY: only immutable 'static flash definitions are published below.
        Some(unsafe { &*cached })
    } else {
        let found = EMBEDDED_BUILTIN_TYPES.get(id.0 as usize).or_else(|| {
            EMBEDDED_SCHEMA_TYPES
                .binary_search_by_key(&id.0, |def| def.id.0)
                .ok()
                .map(|index| &EMBEDDED_SCHEMA_TYPES[index])
        });
        if let Some(definition) = found {
            slot.store(
                core::ptr::from_ref(definition).cast_mut(),
                Ordering::Release,
            );
        }
        found
    };
    definition.filter(|def| type_visible_at(def, EMBEDDED_TYPE_HEAD.load(Ordering::Acquire)))
}
#[cfg(not(feature = "std"))]
#[inline(never)]
pub(super) fn compiled_endpoint_definition(id: DataEndpoint) -> Option<EndpointDefinition> {
    EMBEDDED_BUILTIN_ENDPOINTS
        .iter()
        .find(|def| def.id == id)
        .copied()
        .or_else(|| {
            EMBEDDED_SCHEMA_ENDPOINTS
                .binary_search_by_key(&id.0, |def| def.id.0)
                .ok()
                .map(|index| EMBEDDED_SCHEMA_ENDPOINTS[index])
        })
        .filter(|def| endpoint_visible_at(*def, EMBEDDED_ENDPOINT_HEAD.load(Ordering::Acquire)))
}

#[cfg(not(feature = "std"))]
pub(super) fn push_embedded_endpoint(def: OwnedEndpointDefinition) {
    let node = Box::new(EmbeddedEndpointNode {
        def: materialize_embedded_endpoint(def),
        next: EMBEDDED_ENDPOINT_HEAD.load(Ordering::Relaxed),
    });
    EMBEDDED_ENDPOINT_HEAD.store(Box::into_raw(node), Ordering::Release);
    // After publication: a reader that sees the new generation sees the node.
    bump_schema_generation();
}

#[cfg(not(feature = "std"))]
pub(super) fn push_embedded_type(def: OwnedDataTypeDefinition) {
    let node = Box::new(EmbeddedTypeNode {
        def: materialize_embedded_type(def),
        next: EMBEDDED_TYPE_HEAD.load(Ordering::Relaxed),
    });
    EMBEDDED_TYPE_HEAD.store(Box::into_raw(node), Ordering::Release);
    bump_schema_generation();
}
