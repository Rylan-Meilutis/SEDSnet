//! Runtime schema registration and endpoint/data type queries.

use super::*;

#[unsafe(no_mangle)]
pub extern "C" fn seds_dtype_expected_size(ty_u32: u32) -> i32 {
    let ty = match dtype_from_u32(ty_u32) {
        Ok(t) => t,
        Err(_) => return status_from_err(TelemetryError::InvalidType),
    };

    match fixed_payload_size_if_static(ty) {
        Some(sz) => sz as i32,
        None => 0,
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn seds_endpoint_exists(endpoint: u32) -> bool {
    endpoint_exists(DataEndpoint(endpoint))
}

#[unsafe(no_mangle)]
pub extern "C" fn seds_dtype_exists(ty: u32) -> bool {
    data_type_exists(DataType(ty))
}

/// Sets a type's signed scheduling class: < 0 urgent (above SEDSnet network
/// control, e.g. ABORT), >= 0 ordinary schema order. Local policy only.
/// Returns false when the urgent table is full.
#[unsafe(no_mangle)]
pub extern "C" fn seds_dtype_set_scheduling_class(ty: u32, class: i8) -> bool {
    crate::set_type_scheduling_class(DataType(ty), class)
}

/// Derive an order-independent identity without requiring local registration.
#[unsafe(no_mangle)]
pub extern "C" fn seds_endpoint_identity(
    name: *const c_char,
    name_len: usize,
    out: *mut u32,
) -> i32 {
    if name.is_null() || name_len == 0 || out.is_null() {
        return status_from_err(TelemetryError::BadArg);
    }
    let bytes = unsafe { slice::from_raw_parts(c_char_ptr_as_u8(name), name_len) };
    let Ok(name) = from_utf8(bytes) else {
        return status_from_err(TelemetryError::InvalidUtf8);
    };
    unsafe {
        *out = DataEndpoint::identity(name).0;
    }
    0
}
#[unsafe(no_mangle)]
pub extern "C" fn seds_dtype_identity(name: *const c_char, name_len: usize, out: *mut u32) -> i32 {
    if name.is_null() || name_len == 0 || out.is_null() {
        return status_from_err(TelemetryError::BadArg);
    }
    let bytes = unsafe { slice::from_raw_parts(c_char_ptr_as_u8(name), name_len) };
    let Ok(name) = from_utf8(bytes) else {
        return status_from_err(TelemetryError::InvalidUtf8);
    };
    unsafe {
        *out = DataType::identity(name).0;
    }
    0
}

#[unsafe(no_mangle)]
pub extern "C" fn seds_endpoint_register(
    endpoint: u32,
    name: *const c_char,
    name_len: usize,
    link_local_only: bool,
) -> i32 {
    if name.is_null() {
        return status_from_err(TelemetryError::BadArg);
    }
    let bytes = unsafe { slice::from_raw_parts(c_char_ptr_as_u8(name), name_len) };
    let Ok(name) = from_utf8(bytes) else {
        return status_from_err(TelemetryError::Unpack("endpoint name"));
    };
    ok_or_status(register_endpoint_id(DataEndpoint(endpoint), name, link_local_only).map(|_| ()))
}

#[unsafe(no_mangle)]
pub extern "C" fn seds_endpoint_register_ex(
    endpoint: u32,
    name: *const c_char,
    name_len: usize,
    description: *const c_char,
    description_len: usize,
    link_local_only: bool,
) -> i32 {
    if name.is_null() || (description.is_null() && description_len != 0) {
        return status_from_err(TelemetryError::BadArg);
    }
    let name_bytes = unsafe { slice::from_raw_parts(c_char_ptr_as_u8(name), name_len) };
    let Ok(name) = from_utf8(name_bytes) else {
        return status_from_err(TelemetryError::Unpack("endpoint name"));
    };
    let description = if description_len == 0 {
        ""
    } else {
        let bytes =
            unsafe { slice::from_raw_parts(c_char_ptr_as_u8(description), description_len) };
        let Ok(description) = from_utf8(bytes) else {
            return status_from_err(TelemetryError::Unpack("endpoint description"));
        };
        description
    };
    ok_or_status(
        register_endpoint_id_with_description(
            DataEndpoint(endpoint),
            name,
            description,
            link_local_only,
        )
        .map(|_| ()),
    )
}

#[unsafe(no_mangle)]
pub extern "C" fn seds_dtype_register(
    ty: u32,
    name: *const c_char,
    name_len: usize,
    is_static: bool,
    element_count: usize,
    message_data_type: u8,
    message_class: u8,
    reliable: u8,
    priority: u8,
    endpoints: *const u32,
    num_endpoints: usize,
) -> i32 {
    seds_dtype_register_ex(
        ty,
        name,
        name_len,
        ptr::null(),
        0,
        is_static,
        element_count,
        message_data_type,
        message_class,
        reliable,
        priority,
        endpoints,
        num_endpoints,
    )
}

#[unsafe(no_mangle)]
#[allow(clippy::too_many_arguments)]
pub extern "C" fn seds_dtype_register_ex(
    ty: u32,
    name: *const c_char,
    name_len: usize,
    description: *const c_char,
    description_len: usize,
    is_static: bool,
    element_count: usize,
    message_data_type: u8,
    message_class: u8,
    reliable: u8,
    priority: u8,
    endpoints: *const u32,
    num_endpoints: usize,
) -> i32 {
    if name.is_null()
        || (description.is_null() && description_len != 0)
        || (num_endpoints > 0 && endpoints.is_null())
    {
        return status_from_err(TelemetryError::BadArg);
    }
    let name_bytes = unsafe { slice::from_raw_parts(c_char_ptr_as_u8(name), name_len) };
    let Ok(name) = from_utf8(name_bytes) else {
        return status_from_err(TelemetryError::Unpack("data type name"));
    };
    let description = if description_len == 0 {
        ""
    } else {
        let bytes =
            unsafe { slice::from_raw_parts(c_char_ptr_as_u8(description), description_len) };
        let Ok(description) = from_utf8(bytes) else {
            return status_from_err(TelemetryError::Unpack("data type description"));
        };
        description
    };
    let Some(data_type) = message_data_type_from_code(message_data_type) else {
        return status_from_err(TelemetryError::BadArg);
    };
    let Some(class) = message_class_from_code(message_class) else {
        return status_from_err(TelemetryError::BadArg);
    };
    let Some(reliable) = reliable_from_code(reliable) else {
        return status_from_err(TelemetryError::BadArg);
    };
    let Some(e2e_encryption) = e2e_encryption_policy_from_code(0) else {
        return status_from_err(TelemetryError::BadArg);
    };
    let element = if is_static {
        MessageElement::Static(element_count, data_type, class)
    } else {
        MessageElement::Dynamic(data_type, class)
    };
    let endpoint_ids = if num_endpoints == 0 {
        &[][..]
    } else {
        unsafe { slice::from_raw_parts(endpoints, num_endpoints) }
    };
    let eps: Vec<DataEndpoint> = endpoint_ids.iter().copied().map(DataEndpoint).collect();
    ok_or_status(
        register_data_type_id_with_description_and_e2e_encryption(
            DataType(ty),
            name,
            description,
            element,
            &eps,
            reliable,
            priority,
            e2e_encryption,
        )
        .map(|_| ()),
    )
}

#[unsafe(no_mangle)]
pub extern "C" fn seds_dtype_set_e2e_encryption_policy(ty: u32, policy: u8) -> i32 {
    let Some(policy) = e2e_encryption_policy_from_code(policy) else {
        return status_from_err(TelemetryError::BadArg);
    };
    ok_or_status(set_data_type_e2e_encryption_policy(DataType(ty), policy))
}

#[unsafe(no_mangle)]
pub extern "C" fn seds_schema_register_json_bytes(json: *const u8, json_len: usize) -> i32 {
    if json.is_null() {
        return status_from_err(TelemetryError::BadArg);
    }
    let bytes = unsafe { slice::from_raw_parts(json, json_len) };
    ok_or_status(register_schema_json_bytes(bytes))
}

#[unsafe(no_mangle)]
pub extern "C" fn seds_schema_register_json_file(path: *const c_char, path_len: usize) -> i32 {
    if path.is_null() {
        return status_from_err(TelemetryError::BadArg);
    }
    let bytes = unsafe { slice::from_raw_parts(c_char_ptr_as_u8(path), path_len) };
    let Ok(path) = from_utf8(bytes) else {
        return status_from_err(TelemetryError::Unpack("schema json path"));
    };
    #[cfg(feature = "std")]
    {
        ok_or_status(crate::config::register_schema_json_path(path))
    }
    #[cfg(not(feature = "std"))]
    {
        let _ = path;
        status_from_err(TelemetryError::BadArg)
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn seds_endpoint_get_info(endpoint: u32, out: *mut SedsEndpointInfo) -> i32 {
    if out.is_null() {
        return status_from_err(TelemetryError::BadArg);
    }
    let Some(def) = endpoint_definition(DataEndpoint(endpoint)) else {
        unsafe {
            *out = SedsEndpointInfo {
                exists: false,
                id: endpoint,
                link_local_only: false,
                name: ptr::null(),
                name_len: 0,
                description: ptr::null(),
                description_len: 0,
            };
        }
        return status_from_result_code(SedsResult::SedsOk);
    };
    let meta = get_endpoint_meta(def.id);
    let name = meta.name_ref();
    let description = meta.description_ref();
    unsafe {
        *out = SedsEndpointInfo {
            exists: true,
            id: def.id.as_u32(),
            link_local_only: def.link_local_only,
            name: name.as_ptr() as *const c_char,
            name_len: name.len(),
            description: description.as_ptr() as *const c_char,
            description_len: description.len(),
        };
    }
    status_from_result_code(SedsResult::SedsOk)
}

#[unsafe(no_mangle)]
pub extern "C" fn seds_endpoint_get_info_by_name(
    name: *const c_char,
    name_len: usize,
    out: *mut SedsEndpointInfo,
) -> i32 {
    if name.is_null() || out.is_null() {
        return status_from_err(TelemetryError::BadArg);
    }
    let bytes = unsafe { slice::from_raw_parts(c_char_ptr_as_u8(name), name_len) };
    let Ok(name) = from_utf8(bytes) else {
        return status_from_err(TelemetryError::Unpack("endpoint name"));
    };
    let Some(def) = endpoint_definition_by_name(name) else {
        unsafe {
            *out = SedsEndpointInfo {
                exists: false,
                id: 0,
                link_local_only: false,
                name: ptr::null(),
                name_len: 0,
                description: ptr::null(),
                description_len: 0,
            };
        }
        return status_from_result_code(SedsResult::SedsOk);
    };
    let meta = get_endpoint_meta(def.id);
    let name = meta.name_ref();
    let description = meta.description_ref();
    unsafe {
        *out = SedsEndpointInfo {
            exists: true,
            id: def.id.as_u32(),
            link_local_only: def.link_local_only,
            name: name.as_ptr() as *const c_char,
            name_len: name.len(),
            description: description.as_ptr() as *const c_char,
            description_len: description.len(),
        };
    }
    status_from_result_code(SedsResult::SedsOk)
}

#[unsafe(no_mangle)]
pub extern "C" fn seds_dtype_get_info(
    ty: u32,
    endpoints_out: *mut u32,
    endpoints_cap: usize,
    out: *mut SedsDataTypeInfo,
) -> i32 {
    if out.is_null() {
        return status_from_err(TelemetryError::BadArg);
    }
    let Some(meta) = crate::config::try_get_message_meta(DataType(ty)) else {
        unsafe {
            *out = SedsDataTypeInfo {
                exists: false,
                id: ty,
                is_static: false,
                element_count: 0,
                message_data_type: 0,
                message_class: 0,
                reliable: 0,
                priority: 0,
                e2e_encryption: 0,
                fixed_size: 0,
                endpoints: ptr::null(),
                num_endpoints: 0,
                name: ptr::null(),
                name_len: 0,
                description: ptr::null(),
                description_len: 0,
            };
        }
        return status_from_result_code(SedsResult::SedsOk);
    };
    if !endpoints_out.is_null() {
        if meta.endpoints.len() > endpoints_cap {
            return status_from_err(TelemetryError::BadArg);
        }
        for (idx, ep) in meta.endpoints.iter().enumerate() {
            unsafe {
                *endpoints_out.add(idx) = ep.as_u32();
            }
        }
    }
    let (is_static, count, data_type, class) = match meta.element {
        MessageElement::Static(count, data_type, class) => (true, count, data_type, class),
        MessageElement::Dynamic(data_type, class) => (false, 0, data_type, class),
    };
    let name = meta.name_ref();
    let description = meta.description_ref();
    unsafe {
        *out = SedsDataTypeInfo {
            exists: true,
            id: ty,
            is_static,
            element_count: count,
            message_data_type: message_data_type_code(data_type),
            message_class: message_class_code(class),
            reliable: reliable_code(meta.reliable),
            priority: meta.priority,
            e2e_encryption: e2e_encryption_policy_code(meta.e2e_encryption),
            fixed_size: fixed_payload_size_if_static(DataType(ty)).unwrap_or(0),
            endpoints: endpoints_out,
            num_endpoints: meta.endpoints.len(),
            name: name.as_ptr() as *const c_char,
            name_len: name.len(),
            description: description.as_ptr() as *const c_char,
            description_len: description.len(),
        };
    }
    status_from_result_code(SedsResult::SedsOk)
}

#[unsafe(no_mangle)]
pub extern "C" fn seds_dtype_get_info_by_name(
    name: *const c_char,
    name_len: usize,
    endpoints_out: *mut u32,
    endpoints_cap: usize,
    out: *mut SedsDataTypeInfo,
) -> i32 {
    if name.is_null() || out.is_null() {
        return status_from_err(TelemetryError::BadArg);
    }
    let bytes = unsafe { slice::from_raw_parts(c_char_ptr_as_u8(name), name_len) };
    let Ok(name) = from_utf8(bytes) else {
        return status_from_err(TelemetryError::Unpack("data type name"));
    };
    let Some(ty) = DataType::try_named(name) else {
        unsafe {
            *out = SedsDataTypeInfo {
                exists: false,
                id: 0,
                is_static: false,
                element_count: 0,
                message_data_type: 0,
                message_class: 0,
                reliable: 0,
                priority: 0,
                e2e_encryption: 0,
                fixed_size: 0,
                endpoints: ptr::null(),
                num_endpoints: 0,
                name: ptr::null(),
                name_len: 0,
                description: ptr::null(),
                description_len: 0,
            };
        }
        return status_from_result_code(SedsResult::SedsOk);
    };
    seds_dtype_get_info(ty.as_u32(), endpoints_out, endpoints_cap, out)
}

#[unsafe(no_mangle)]
pub extern "C" fn seds_endpoint_remove(endpoint: u32) -> i32 {
    ok_or_status(remove_endpoint(DataEndpoint(endpoint)).map(|_| ()))
}

#[unsafe(no_mangle)]
pub extern "C" fn seds_endpoint_remove_by_name(name: *const c_char, name_len: usize) -> i32 {
    if name.is_null() {
        return status_from_err(TelemetryError::BadArg);
    }
    let bytes = unsafe { slice::from_raw_parts(c_char_ptr_as_u8(name), name_len) };
    let Ok(name) = from_utf8(bytes) else {
        return status_from_err(TelemetryError::Unpack("endpoint name"));
    };
    ok_or_status(remove_endpoint_by_name(name).map(|_| ()))
}

#[unsafe(no_mangle)]
pub extern "C" fn seds_dtype_remove(ty: u32) -> i32 {
    ok_or_status(remove_data_type(DataType(ty)).map(|_| ()))
}

#[unsafe(no_mangle)]
pub extern "C" fn seds_dtype_remove_by_name(name: *const c_char, name_len: usize) -> i32 {
    if name.is_null() {
        return status_from_err(TelemetryError::BadArg);
    }
    let bytes = unsafe { slice::from_raw_parts(c_char_ptr_as_u8(name), name_len) };
    let Ok(name) = from_utf8(bytes) else {
        return status_from_err(TelemetryError::Unpack("data type name"));
    };
    ok_or_status(remove_data_type_by_name(name).map(|_| ()))
}
