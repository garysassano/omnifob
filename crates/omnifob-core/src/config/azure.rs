//! The keys of the `azure` integration.

use serde::{Deserialize, Serialize};

/// The Microsoft Azure cloud environment an integration signs in to.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize, Serialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(rename_all = "kebab-case")]
pub enum AzureCloud {
    /// Azure Public Cloud (`login.microsoftonline.com`, `management.azure.com`).
    #[default]
    Public,
    /// Azure US Government (`login.microsoftonline.us`, `management.usgovcloudapi.net`).
    UsGov,
    /// Azure China 21Vianet (`login.chinacloudapi.cn`, `management.chinacloudapi.cn`).
    China,
}

impl AzureCloud {
    pub fn login_host(self) -> &'static str {
        match self {
            Self::Public => "https://login.microsoftonline.com",
            Self::UsGov => "https://login.microsoftonline.us",
            Self::China => "https://login.chinacloudapi.cn",
        }
    }

    pub fn arm_host(self) -> &'static str {
        match self {
            Self::Public => "https://management.azure.com",
            Self::UsGov => "https://management.usgovcloudapi.net",
            Self::China => "https://management.chinacloudapi.cn",
        }
    }

    pub fn management_scope(self) -> &'static str {
        match self {
            Self::Public => {
                "https://management.core.windows.net//.default offline_access openid profile"
            }
            Self::UsGov => {
                "https://management.core.usgovcloudapi.net//.default offline_access openid profile"
            }
            Self::China => {
                "https://management.core.chinacloudapi.cn//.default offline_access openid profile"
            }
        }
    }

    pub fn portal_host(self) -> &'static str {
        match self {
            Self::Public => "https://portal.azure.com",
            Self::UsGov => "https://portal.azure.us",
            Self::China => "https://portal.azure.cn",
        }
    }

    /// The `ARM_ENVIRONMENT` value Terraform's azurerm provider reads for
    /// sovereign clouds (`None` for Public, which is Terraform's default).
    pub fn arm_environment(self) -> Option<&'static str> {
        match self {
            Self::Public => None,
            Self::UsGov => Some("usgovernment"),
            Self::China => Some("china"),
        }
    }
}

/// A Microsoft Entra ID account (`type = "azure"`), signed in the way
/// `az login` signs in. Profiles are the account in each subscription.
#[derive(Debug, Clone, Default, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct AzureConfig {
    /// The Azure cloud: `public` (default), `us-gov` or `china`.
    #[serde(default)]
    pub cloud: AzureCloud,
    /// The tenant to sign in to (ID or domain); by default `organizations`,
    /// which finds every tenant the account belongs to.
    #[serde(default)]
    pub tenant: Option<String>,
    /// Tenant IDs to skip during multi-tenant discovery (`tenant` unset).
    #[serde(default)]
    pub exclude_tenants: Vec<String>,
    /// The subscriptions to offer (IDs); by default every one the account
    /// can see, listed at `fob sync`.
    #[serde(default)]
    pub subscriptions: Option<Vec<String>>,
    /// The browser in `[browsers]` that this integration's sign-ins and
    /// consoles open in; by default the system's.
    #[serde(default)]
    pub browser: Option<String>,
}

fn check_tenant(key: &str, tenant: &str) -> Result<(), String> {
    if tenant.is_empty()
        || !tenant
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-'))
    {
        return Err(format!(
            "{key} '{tenant}' must be a tenant ID or domain, such as contoso.onmicrosoft.com"
        ));
    }
    Ok(())
}

impl AzureConfig {
    /// The checks the config gets when it loads. `tenant` becomes part of
    /// Entra ID's URLs, so it must be a tenant ID or domain.
    pub(crate) fn validate(&self) -> Result<(), String> {
        if let Some(tenant) = &self.tenant {
            check_tenant("tenant", tenant)?;
        }
        for tenant in &self.exclude_tenants {
            check_tenant("exclude_tenants", tenant)?;
        }
        if let Some(subscriptions) = &self.subscriptions
            && subscriptions.iter().any(|s| s.trim().is_empty())
        {
            return Err("subscriptions must not hold an empty ID".to_string());
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tenants_are_ids_or_domains() {
        let config = |tenant: &str| AzureConfig {
            tenant: Some(tenant.into()),
            ..Default::default()
        };
        assert!(config("contoso.onmicrosoft.com").validate().is_ok());
        assert!(
            config("11111111-2222-3333-4444-555555555555")
                .validate()
                .is_ok()
        );
        for bad in ["", "a/b", "x?y", "../oauth2"] {
            assert!(config(bad).validate().is_err(), "{bad:?}");
        }
    }
}
