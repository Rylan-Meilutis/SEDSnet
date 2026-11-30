//! Router configuration.

use super::*;

#[derive(Debug, Clone)]
pub struct RouterConfig {
    pub(super) role: crate::routing_config::RoutingRole,
    /// Handlers for local endpoints.
    handlers: Arc<[EndpointHandler]>,
    /// Whether to enable reliable ordering/ACKs for reliable data types.
    reliable_enabled: bool,
    /// Optional per-router sender override.
    sender: Option<Arc<str>>,
    /// Address assignment policy used for P2P routing.
    address_mode: AddressAssignmentMode,
    /// Callbacks invoked when conflict resolution changes this router's identity.
    address_change_handlers: Arc<[AddressChangeHandler]>,
    /// End-to-end cryptography behavior for user data.
    e2e_encryption: RouterE2eEncryptionMode,
    /// Application-defined key id passed to the cryptography provider.
    e2e_key_id: u32,
    memory: RuntimeMemoryConfig,
    pub(super) preferred_discovery_master: Option<Arc<str>>,
    #[cfg(feature = "timesync")]
    timesync: Option<TimeSyncConfig>,
}

impl RouterConfig {
    pub(crate) fn relay() -> Self {
        let mut cfg = Self::default().with_sender("RELAY");
        cfg.role = crate::routing_config::RoutingRole::Relay;
        cfg
    }

    pub(crate) fn configured_sender(&self) -> Arc<str> {
        self.sender
            .clone()
            .unwrap_or_else(|| Arc::from(runtime_device_identifier()))
    }

    /// Default router E2E mode.
    ///
    /// Routers prefer encrypted payloads automatically for data types that request it.
    pub fn default_e2e_encryption_mode() -> RouterE2eEncryptionMode {
        RouterE2eEncryptionMode::Preferred
    }

    /// Create a new router configuration with the specified local endpoint handlers.
    pub fn new<H>(handlers: H) -> Self
    where
        H: Into<Arc<[EndpointHandler]>>,
    {
        let handlers: Arc<[EndpointHandler]> = handlers.into();
        assert!(
            handlers
                .iter()
                .all(|handler| !endpoint_is_router_internal(handler.endpoint)),
            "reserved internal endpoint handlers must not be user-registered"
        );
        Self {
            role: crate::routing_config::RoutingRole::Router,
            handlers,
            reliable_enabled: true,
            sender: None,
            address_mode: AddressAssignmentMode::Dynamic,
            address_change_handlers: Arc::from([]),
            e2e_encryption: Self::default_e2e_encryption_mode(),
            e2e_key_id: 0,
            memory: RuntimeMemoryConfig::default(),
            preferred_discovery_master: None,
            #[cfg(feature = "timesync")]
            timesync: None,
        }
    }

    /// Enable or disable reliable delivery for this router instance.
    pub fn with_reliable_enabled(mut self, enabled: bool) -> Self {
        self.reliable_enabled = enabled;
        self
    }

    /// Override the sender identifier for this router instance.
    pub fn with_sender<S: AsRef<str>>(mut self, sender: S) -> Self {
        self.sender = Some(Arc::from(sender.as_ref()));
        self
    }

    /// Alias for `with_sender`; discovery uses this name for P2P service resolution.
    pub fn with_hostname<S: AsRef<str>>(self, hostname: S) -> Self {
        self.with_sender(hostname)
    }

    /// Request a dynamic address assigned by the discovered network authority.
    pub fn with_dynamic_address(mut self) -> Self {
        self.address_mode = AddressAssignmentMode::Dynamic;
        self
    }

    /// Request a preferred address. It is kept when unique and reassigned on conflict.
    pub fn with_requested_address(mut self, address: NodeAddress) -> Self {
        self.address_mode = AddressAssignmentMode::Requested(address);
        self
    }

    /// Require a static address. If two static nodes conflict, the oldest keeps it.
    pub fn with_static_address(mut self, address: NodeAddress) -> Self {
        self.address_mode = AddressAssignmentMode::Static(address);
        self
    }

    /// Register a callback for local address or hostname changes after conflict resolution.
    pub fn on_address_change<F>(mut self, f: F) -> Self
    where
        F: Fn(AddressChange) -> TelemetryResult<()> + Send + Sync + 'static,
    {
        let mut handlers = self.address_change_handlers.to_vec();
        handlers.push(AddressChangeHandler {
            handler: Arc::new(f),
        });
        self.address_change_handlers = Arc::from(handlers);
        self
    }

    /// Configure this router's end-to-end cryptography policy.
    pub fn with_e2e_encryption(mut self, mode: RouterE2eEncryptionMode) -> Self {
        self.e2e_encryption = mode;
        self
    }

    /// Configure the application-defined key id used for E2E encrypted payloads.
    pub fn with_e2e_key_id(mut self, key_id: u32) -> Self {
        self.e2e_key_id = key_id;
        self
    }

    /// Override per-router queue and dedupe memory limits.
    pub fn with_memory_config(mut self, memory: RuntimeMemoryConfig) -> TelemetryResult<Self> {
        memory.validate()?;
        self.memory = memory;
        Ok(self)
    }

    /// Prefer a named router as discovery master whenever it is visible.
    ///
    /// All routers in a deployment should use the same preference. If that
    /// router is absent, normal topology-based election is used. Discovery
    /// leadership remains independent from time-sync source priority.
    pub fn with_preferred_discovery_master<S: AsRef<str>>(mut self, hostname: S) -> Self {
        let hostname = hostname.as_ref();
        self.preferred_discovery_master = if hostname.is_empty() {
            None
        } else {
            Some(Arc::from(hostname))
        };
        self
    }

    #[cfg(feature = "timesync")]
    /// Enables and configures built-in time synchronization for this router.
    pub fn with_timesync(mut self, cfg: TimeSyncConfig) -> Self {
        self.timesync = Some(cfg);
        self
    }

    #[inline]
    /// Check if the specified endpoint is local to this router.
    fn is_local_endpoint(&self, ep: DataEndpoint) -> bool {
        if endpoint_is_router_internal(ep) {
            return false;
        }
        self.handlers.iter().any(|h| h.endpoint == ep)
    }

    #[inline]
    fn reliable_enabled(&self) -> bool {
        self.reliable_enabled
    }

    #[inline]
    pub(super) fn address_mode(&self) -> AddressAssignmentMode {
        self.address_mode
    }

    #[inline]
    fn e2e_encryption(&self) -> RouterE2eEncryptionMode {
        self.e2e_encryption
    }

    #[inline]
    fn e2e_key_id(&self) -> u32 {
        self.e2e_key_id
    }

    #[cfg(feature = "timesync")]
    #[inline]
    pub(super) fn timesync_config(&self) -> Option<TimeSyncConfig> {
        self.timesync
    }

    #[inline]
    pub(crate) fn memory_config(&self) -> RuntimeMemoryConfig {
        self.memory
    }
}

impl Default for RouterConfig {
    fn default() -> Self {
        Self {
            role: crate::routing_config::RoutingRole::Router,
            handlers: Arc::from([]),
            reliable_enabled: true,
            sender: None,
            address_mode: AddressAssignmentMode::Dynamic,
            address_change_handlers: Arc::from([]),
            e2e_encryption: Self::default_e2e_encryption_mode(),
            e2e_key_id: 0,
            memory: RuntimeMemoryConfig::default(),
            preferred_discovery_master: None,
            #[cfg(feature = "timesync")]
            timesync: None,
        }
    }
}

/// Retain application configuration only for a participating router. Both
/// roles consume the same builder; a forwarding-only core keeps no dormant
/// handler, address-assignment, encryption-origin or local-clock configuration.
#[derive(Debug)]
pub(super) struct ActiveRoutingConfig {
    pub(super) role: crate::routing_config::RoutingRole,
    reliable_enabled: bool,
    pub(super) local: Option<Box<RouterConfig>>,
}
impl ActiveRoutingConfig {
    pub(super) fn new(cfg: RouterConfig) -> Self {
        let role = cfg.role;
        Self {
            role,
            reliable_enabled: cfg.reliable_enabled(),
            local: role.local_services().then(|| Box::new(cfg)),
        }
    }
    pub(super) fn handlers(&self) -> &[EndpointHandler] {
        self.local.as_ref().map_or(&[], |cfg| cfg.handlers.as_ref())
    }
    pub(super) fn address_change_handlers(&self) -> &[AddressChangeHandler] {
        self.local
            .as_ref()
            .map_or(&[], |cfg| cfg.address_change_handlers.as_ref())
    }
    pub(super) fn is_local_endpoint(&self, ep: DataEndpoint) -> bool {
        self.local
            .as_ref()
            .is_some_and(|cfg| cfg.is_local_endpoint(ep))
    }
    pub(super) fn reliable_enabled(&self) -> bool {
        self.reliable_enabled
    }
    pub(super) fn e2e_encryption(&self) -> RouterE2eEncryptionMode {
        self.local
            .as_ref()
            .map_or(RouterE2eEncryptionMode::Disabled, |cfg| {
                cfg.e2e_encryption()
            })
    }
    pub(super) fn e2e_key_id(&self) -> u32 {
        self.local.as_ref().map_or(0, |cfg| cfg.e2e_key_id())
    }
    #[cfg(feature = "timesync")]
    pub(super) fn timesync_config(&self) -> Option<TimeSyncConfig> {
        self.local.as_ref().and_then(|cfg| cfg.timesync_config())
    }
}
