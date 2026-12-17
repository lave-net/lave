//! Pure, runtime-agnostic protocol and policy state machines for Lave.
//!
//! Zero `unsafe` code and zero async runtime dependencies so this crate compiles
//! identically on macOS, iOS, Linux, `OpenWrt`, Windows, and Android.

pub mod anytls;
pub mod connect;
pub mod dns;
pub mod domain;
pub mod fast_route;
pub mod matcher;
pub mod mmdb;
pub mod packet;
pub mod plugin;
pub mod policy;
pub mod profile;
#[doc(hidden)]
pub mod recency;
pub mod resources;
pub mod rule_mixer;
pub mod rulelist;
pub mod sniff;
pub mod socks;
pub mod sub_import;
pub mod wrl;
pub mod zhidu;

pub use connect::ConnectResponse;
pub use domain::{Domain, HostLiteral};
pub use fast_route::{IpIntervalBuilder, IpIntervalMap, RouteMemoCache, RouteMemoStats};
pub use mmdb::{MmdbError, MmdbMetadata, MmdbReader};
pub use packet::{
    DnsAssociationMatch, FakeIpPool, PacketDnsAssociations, PacketPlaneCounters,
    PacketPlaneDirection, QuicInitial, VirtualDnsDatagram,
};
pub use plugin::{
    CompiledPluginSet, CompiledRewrite, CompiledScript, DeviceRole, InstalledPlugin,
    MatchedRewrite, MitmHostEntry, PluginArgumentKind, PluginArgumentSpec, PluginError,
    PluginFormat, PluginHostEntry, PluginManifest, PluginPlacement, PluginRewriteRule,
    PluginRuleEntry, PluginRuleModule, PluginScriptKind, PluginScriptSpec, PluginSyncBundle,
    PluginSyncDiff, PluginSyncStrategy, RewriteAction, compile_plugin_set, convert_plugin_rules,
    merge_sync_bundles, parse_plugin, plugin_module_name,
};
pub use policy::{Gateway, Policy, Route, RouteDecision, SuffixIndex};
pub use profile::{
    CompiledRoutingProfile, NetworkKind, ProfileDnsConfig, ProfileDnsSettings, ProfileError,
    ProfileGroup, ProfileNode, ProfileRoute, ProfileSummary,
};
pub use resources::{
    CompiledExternalResources, CompiledGeoIndexJson, ExternalDecisionOutcome,
    ExternalResourceBundleSpec, ExternalRuleMatch, ExternalRuleSetSpec, ResourceInspectReport,
    compile_geo_index, convert_subscription_to_profile_json, inspect_external_resource,
};
pub use rule_mixer::{MixedProfile, RuleMixError, RuleOverlayInfo, mix_rule_overlay};
pub use sniff::{SniffedHost, SniffedProtocol, sniff_initial_payload};
pub use socks::{Address, Command, ReplyCode, SocksTarget};
pub use sub_import::{
    ImportReport, OmittedNode, SkippedProvider, SubscriptionImport, import_subscription,
};
pub use wrl::{
    ForeignImportResult, WrlAction, WrlCompileError, WrlCompileReport, WrlDecisionOutcome,
    WrlDiagnostic, WrlDnsMode, WrlEgressIntent, WrlEngine, WrlExplanation, WrlMatch, WrlModifiers,
    WrlQuery, import_foreign_rules,
};
pub use zhidu::{
    DEFAULT_ZHIDU_CN_CIDR_URL, DEFAULT_ZHIDU_WORKBENCH_ORIGIN, LAVE_CAPABILITIES_HEADER,
    LAVE_CLIENT_CAPABILITIES, ZhiduGeoResources, ZhiduOmittedNode, ZhiduProfileMeta,
    ZhiduUrlResolution, build_zhidu_rule_handoff_url, build_zhidu_rule_handoff_url_with_collection,
    inspect_zhidu_delivery_url, mask_zhidu_url,
};

use thiserror::Error;

/// Unified protocol and configuration error type shared across Lave core modules.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum KernelError {
    #[error("invalid host")]
    InvalidHost,
    #[error("invalid port")]
    InvalidPort,
    #[error("invalid policy configuration")]
    InvalidConfig,
    #[error("invalid protocol request or response")]
    InvalidRequest,
    #[error("unsupported SOCKS command")]
    UnsupportedCommand,
    #[error("unsupported SOCKS address type")]
    UnsupportedAddress,
}
