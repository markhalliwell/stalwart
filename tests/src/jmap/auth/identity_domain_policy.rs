/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use crate::directory::internal::TestInternalDirectory;
use crate::jmap::JMAPTest;
use common::config::jmap::settings::IdentityDomainPolicy;
use directory::{
    Type,
    backend::internal::{
        PrincipalField, PrincipalSet, PrincipalUpdate, PrincipalValue,
        manage::{ManageDirectory, UpdatePrincipal},
    },
};
use jmap_client::{
    Error,
    core::set::SetErrorType,
};
use std::sync::Arc;

pub async fn test(params: &mut JMAPTest) {
    println!("Running Identity Domain Policy tests...");

    let server = params.server.clone();
    let store = server.store();
    let account = params.account("jdoe@example.com");
    let client = &account.client;

    // Save original core so we can restore it later
    let original_core = params.server.inner.shared_core.load_full();

    // ---------------------------------------------------------------
    // Test 1: Default "account" mode rejects unknown address
    // ---------------------------------------------------------------
    println!("  - Test 1: Default account mode rejects unknown address");
    assert!(matches!(
        client
            .identity_create("Test User", "unknown@other-domain.org")
            .await,
        Err(Error::Set(err)) if err.type_ == SetErrorType::InvalidProperties
    ));

    // Account mode allows known address
    let id1 = client
        .identity_create("John Doe", "jdoe@example.com")
        .await
        .unwrap()
        .take_id();

    // Clean up
    client.identity_destroy(&id1).await.unwrap();

    // ---------------------------------------------------------------
    // Test 2: "server" mode allows managed domain, rejects external
    // ---------------------------------------------------------------
    println!("  - Test 2: Server mode allows managed domain, rejects external");
    {
        let mut new_core = original_core.as_ref().clone();
        new_core.jmap.identity_allowed_domains = IdentityDomainPolicy::Server;
        params.server.inner.shared_core.store(Arc::new(new_core));
    }

    // example.com is a managed domain (created during test setup)
    let id2 = client
        .identity_create("Server Mode Test", "any-user@example.com")
        .await
        .unwrap()
        .take_id();

    // External domain should be rejected
    assert!(matches!(
        client
            .identity_create("External Test", "user@external-domain.org")
            .await,
        Err(Error::Set(err)) if err.type_ == SetErrorType::InvalidProperties
    ));

    client.identity_destroy(&id2).await.unwrap();

    // ---------------------------------------------------------------
    // Test 3: Domain list mode allows listed, rejects unlisted
    // ---------------------------------------------------------------
    println!("  - Test 3: Domain list mode allows listed domain, rejects unlisted");
    {
        let mut new_core = original_core.as_ref().clone();
        new_core.jmap.identity_allowed_domains =
            IdentityDomainPolicy::Domains(vec!["allowed.com".into(), "also-ok.org".into()]);
        params.server.inner.shared_core.store(Arc::new(new_core));
    }

    let id3 = client
        .identity_create("Allowed Domain", "me@allowed.com")
        .await
        .unwrap()
        .take_id();

    assert!(matches!(
        client
            .identity_create("Unlisted Domain", "me@not-listed.com")
            .await,
        Err(Error::Set(err)) if err.type_ == SetErrorType::InvalidProperties
    ));

    // Even a managed domain like example.com should be rejected if not in the list
    assert!(matches!(
        client
            .identity_create("Managed But Unlisted", "me@example.com")
            .await,
        Err(Error::Set(err)) if err.type_ == SetErrorType::InvalidProperties
    ));

    client.identity_destroy(&id3).await.unwrap();

    // ---------------------------------------------------------------
    // Test 4: Per-user override takes precedence over global config
    // ---------------------------------------------------------------
    println!("  - Test 4: Per-user override takes precedence over global");
    // Set global to "account" (strict)
    {
        let mut new_core = original_core.as_ref().clone();
        new_core.jmap.identity_allowed_domains = IdentityDomainPolicy::Account;
        params.server.inner.shared_core.store(Arc::new(new_core));
    }

    // Clear access token cache so the principal is re-fetched
    params.server.inner.cache.access_tokens.clear();

    // Set per-user override to "server" — jdoe should now be allowed to create
    // identities at any managed domain despite global being "account"
    let account_id = account.id.document_id();
    store
        .update_principal(
            UpdatePrincipal::by_id(account_id)
                .with_updates(vec![PrincipalUpdate::set(
                    PrincipalField::IdentityDomainPolicy,
                    PrincipalValue::StringList(vec!["server".into()]),
                )]),
        )
        .await
        .unwrap();
    params.server.inner.cache.access_tokens.clear();

    let id4 = client
        .identity_create("User Override Test", "any-user@example.com")
        .await
        .unwrap()
        .take_id();

    client.identity_destroy(&id4).await.unwrap();

    // Clean up user override
    store
        .update_principal(
            UpdatePrincipal::by_id(account_id)
                .with_updates(vec![PrincipalUpdate::set(
                    PrincipalField::IdentityDomainPolicy,
                    PrincipalValue::StringList(vec![]),
                )]),
        )
        .await
        .unwrap();
    params.server.inner.cache.access_tokens.clear();

    // ---------------------------------------------------------------
    // Test 5: Per-role override takes effect when user has no override
    // ---------------------------------------------------------------
    println!("  - Test 5: Per-role override applies via role membership");
    // Set global to "account" (strict)
    {
        let mut new_core = original_core.as_ref().clone();
        new_core.jmap.identity_allowed_domains = IdentityDomainPolicy::Account;
        params.server.inner.shared_core.store(Arc::new(new_core));
    }

    // Create a role with a domain list policy
    let _role_id = store
        .create_principal(
            PrincipalSet::new(0, Type::Role)
                .with_field(PrincipalField::Name, "identity-policy-role")
                .with_field(
                    PrincipalField::IdentityDomainPolicy,
                    PrincipalValue::StringList(vec![
                        "domain:role-allowed.com".into(),
                        "domain:example.com".into(),
                    ]),
                ),
            None,
            None,
        )
        .await
        .unwrap();

    // Assign the role to jdoe
    store
        .add_to_group("jdoe@example.com", "identity-policy-role")
        .await;
    params.server.inner.cache.access_tokens.clear();

    // Now jdoe should be able to create identities at role-allowed.com
    let id5 = client
        .identity_create("Role Policy Test", "me@role-allowed.com")
        .await
        .unwrap()
        .take_id();

    // But not at an unlisted domain
    assert!(matches!(
        client
            .identity_create("Role Reject Test", "me@not-in-role.com")
            .await,
        Err(Error::Set(err)) if err.type_ == SetErrorType::InvalidProperties
    ));

    client.identity_destroy(&id5).await.unwrap();

    // ---------------------------------------------------------------
    // Test 6: Cascade — user override beats role override
    // ---------------------------------------------------------------
    println!("  - Test 6: User override beats role override in cascade");
    // jdoe still has the role from Test 5 (domain list: role-allowed.com, example.com)
    // Set a user override to "server" which should take precedence
    store
        .update_principal(
            UpdatePrincipal::by_id(account_id)
                .with_updates(vec![PrincipalUpdate::set(
                    PrincipalField::IdentityDomainPolicy,
                    PrincipalValue::StringList(vec!["server".into()]),
                )]),
        )
        .await
        .unwrap();
    params.server.inner.cache.access_tokens.clear();

    // With user override "server", should be able to use any managed domain
    // even though role only allows role-allowed.com and example.com
    let id6 = client
        .identity_create("Cascade Test", "jdoe@example.com")
        .await
        .unwrap()
        .take_id();

    // External domain should still be rejected (server mode checks managed domains)
    assert!(matches!(
        client
            .identity_create("Cascade External", "me@external.org")
            .await,
        Err(Error::Set(err)) if err.type_ == SetErrorType::InvalidProperties
    ));

    client.identity_destroy(&id6).await.unwrap();

    // ---------------------------------------------------------------
    // Cleanup
    // ---------------------------------------------------------------
    println!("  - Cleaning up...");
    // Remove user override
    store
        .update_principal(
            UpdatePrincipal::by_id(account_id)
                .with_updates(vec![PrincipalUpdate::set(
                    PrincipalField::IdentityDomainPolicy,
                    PrincipalValue::StringList(vec![]),
                )]),
        )
        .await
        .unwrap();

    // Remove role membership
    store
        .remove_from_group("jdoe@example.com", "identity-policy-role")
        .await;

    // Delete the test role
    store
        .delete_principal(directory::QueryBy::Name("identity-policy-role"))
        .await
        .unwrap();

    // Restore original core config
    params.server.inner.shared_core.store(original_core);
    params.server.inner.cache.access_tokens.clear();

    println!("  Identity Domain Policy tests passed!");
}
