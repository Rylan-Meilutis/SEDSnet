//! Module-level runtime schema registration and lookup functions.

use super::*;

/// Canonical wire identity, without registering or allocating schema metadata.
#[pyfunction(name = "endpoint_identity")]
pub fn endpoint_identity_py(name: &str) -> u32 {
    DataEndpoint::identity(name).as_u32()
}

#[pyfunction(name = "data_type_identity")]
pub fn data_type_identity_py(name: &str) -> u32 {
    DataType::identity(name).as_u32()
}

#[pyfunction(name = "endpoint_exists")]
pub fn endpoint_exists_py(endpoint: u32) -> bool {
    endpoint_exists(DataEndpoint(endpoint))
}

#[pyfunction(name = "data_type_exists")]
pub fn data_type_exists_py(ty: u32) -> bool {
    data_type_exists(DataType(ty))
}

#[pyfunction(name = "register_endpoint")]
#[pyo3(signature = (endpoint, name, link_local_only=false, description=""))]
pub fn register_endpoint_py(
    endpoint: u32,
    name: &str,
    link_local_only: bool,
    description: &str,
) -> PyResult<u32> {
    register_endpoint_id_with_description(
        DataEndpoint(endpoint),
        name,
        description,
        link_local_only,
    )
    .map(|ep| ep.as_u32())
    .map_err(py_err_from)
}

#[pyfunction(name = "register_data_type")]
#[pyo3(signature = (ty, name, is_static, element_count, message_data_type, message_class, endpoints, reliable=0, priority=0, description="", e2e_encryption=0)
)]
#[allow(clippy::too_many_arguments)]
pub fn register_data_type_py(
    ty: u32,
    name: &str,
    is_static: bool,
    element_count: usize,
    message_data_type: u8,
    message_class: u8,
    endpoints: Vec<u32>,
    reliable: u8,
    priority: u8,
    description: &str,
    e2e_encryption: u8,
) -> PyResult<u32> {
    let data_type = message_data_type_from_code(message_data_type)
        .ok_or_else(|| PyValueError::new_err("bad message_data_type"))?;
    let class = message_class_from_code(message_class)
        .ok_or_else(|| PyValueError::new_err("bad message_class"))?;
    let reliable =
        reliable_from_code(reliable).ok_or_else(|| PyValueError::new_err("bad reliable"))?;
    let e2e_encryption = e2e_encryption_policy_from_code(e2e_encryption)
        .ok_or_else(|| PyValueError::new_err("bad e2e_encryption"))?;
    let element = if is_static {
        MessageElement::Static(element_count, data_type, class)
    } else {
        MessageElement::Dynamic(data_type, class)
    };
    let eps = endpoints.into_iter().map(DataEndpoint).collect::<Vec<_>>();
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
    .map(|dt| dt.as_u32())
    .map_err(py_err_from)
}

#[pyfunction(name = "endpoint_info")]
pub fn endpoint_info_py(py: Python<'_>, endpoint: u32) -> PyResult<Py<PyAny>> {
    let out = PyDict::new(py);
    if let Some(def) = endpoint_definition(DataEndpoint(endpoint)) {
        out.set_item("exists", true)?;
        out.set_item("id", def.id.as_u32())?;
        out.set_item("name", def.name)?;
        out.set_item("description", def.description)?;
        out.set_item("link_local_only", def.link_local_only)?;
    } else {
        out.set_item("exists", false)?;
        out.set_item("id", endpoint)?;
    }
    Ok(out.unbind().into_any())
}

#[pyfunction(name = "data_type_info")]
pub fn data_type_info_py(py: Python<'_>, ty: u32) -> PyResult<Py<PyAny>> {
    let out = PyDict::new(py);
    if let Some(def) = data_type_definition(DataType(ty)) {
        let (is_static, count, data_type, class) = match def.element {
            MessageElement::Static(count, data_type, class) => (true, count, data_type, class),
            MessageElement::Dynamic(data_type, class) => (false, 0, data_type, class),
        };
        out.set_item("exists", true)?;
        out.set_item("id", def.id.as_u32())?;
        out.set_item("name", def.name)?;
        out.set_item("description", def.description)?;
        out.set_item("is_static", is_static)?;
        out.set_item("element_count", count)?;
        out.set_item("message_data_type", message_data_type_code(data_type))?;
        out.set_item("message_class", message_class_code(class))?;
        out.set_item("reliable", reliable_code(def.reliable))?;
        out.set_item("priority", def.priority)?;
        out.set_item(
            "e2e_encryption",
            crate::config::e2e_encryption_policy_code(def.e2e_encryption),
        )?;
        out.set_item("fixed_size", get_needed_message_size(def.id))?;
        out.set_item(
            "endpoints",
            def.endpoints
                .iter()
                .map(|ep| ep.as_u32())
                .collect::<Vec<_>>(),
        )?;
    } else {
        out.set_item("exists", false)?;
        out.set_item("id", ty)?;
    }
    Ok(out.unbind().into_any())
}

#[pyfunction(name = "endpoint_info_by_name")]
pub fn endpoint_info_by_name_py(py: Python<'_>, name: &str) -> PyResult<Py<PyAny>> {
    let out = PyDict::new(py);
    if let Some(def) = endpoint_definition_by_name(name) {
        out.set_item("exists", true)?;
        out.set_item("id", def.id.as_u32())?;
        out.set_item("name", def.name)?;
        out.set_item("description", def.description)?;
        out.set_item("link_local_only", def.link_local_only)?;
    } else {
        out.set_item("exists", false)?;
        out.set_item("name", name)?;
    }
    Ok(out.unbind().into_any())
}

#[pyfunction(name = "data_type_info_by_name")]
pub fn data_type_info_by_name_py(py: Python<'_>, name: &str) -> PyResult<Py<PyAny>> {
    let out = PyDict::new(py);
    if let Some(def) = data_type_definition_by_name(name) {
        let (is_static, count, data_type, class) = match def.element {
            MessageElement::Static(count, data_type, class) => (true, count, data_type, class),
            MessageElement::Dynamic(data_type, class) => (false, 0, data_type, class),
        };
        out.set_item("exists", true)?;
        out.set_item("id", def.id.as_u32())?;
        out.set_item("name", def.name)?;
        out.set_item("description", def.description)?;
        out.set_item("is_static", is_static)?;
        out.set_item("element_count", count)?;
        out.set_item("message_data_type", message_data_type_code(data_type))?;
        out.set_item("message_class", message_class_code(class))?;
        out.set_item("reliable", reliable_code(def.reliable))?;
        out.set_item("priority", def.priority)?;
        out.set_item(
            "e2e_encryption",
            crate::config::e2e_encryption_policy_code(def.e2e_encryption),
        )?;
        out.set_item("fixed_size", get_needed_message_size(def.id))?;
        out.set_item(
            "endpoints",
            def.endpoints
                .iter()
                .map(|ep| ep.as_u32())
                .collect::<Vec<_>>(),
        )?;
    } else {
        out.set_item("exists", false)?;
        out.set_item("name", name)?;
    }
    Ok(out.unbind().into_any())
}

#[pyfunction(name = "remove_endpoint")]
pub fn remove_endpoint_py(endpoint: u32) -> PyResult<bool> {
    remove_endpoint(DataEndpoint(endpoint)).map_err(py_err_from)
}

#[pyfunction(name = "remove_endpoint_by_name")]
pub fn remove_endpoint_by_name_py(name: &str) -> PyResult<bool> {
    remove_endpoint_by_name(name).map_err(py_err_from)
}

#[pyfunction(name = "remove_data_type")]
pub fn remove_data_type_py(ty: u32) -> PyResult<bool> {
    remove_data_type(DataType(ty)).map_err(py_err_from)
}

#[pyfunction(name = "remove_data_type_by_name")]
pub fn remove_data_type_by_name_py(name: &str) -> PyResult<bool> {
    remove_data_type_by_name(name).map_err(py_err_from)
}

#[pyfunction(name = "register_schema_json_bytes")]
pub fn register_schema_json_bytes_py(data: &Bound<'_, PyAny>) -> PyResult<()> {
    let bytes: &[u8] = data.extract()?;
    register_schema_json_bytes(bytes).map_err(py_err_from)
}

#[pyfunction(name = "register_schema_json_file")]
pub fn register_schema_json_file_py(path: &str) -> PyResult<()> {
    #[cfg(feature = "std")]
    let result = crate::config::register_schema_json_path(path).map_err(py_err_from);

    #[cfg(not(feature = "std"))]
    let result = {
        let _ = path;
        Err(PyRuntimeError::new_err(
            "schema JSON file loading requires std",
        ))
    };

    result
}
