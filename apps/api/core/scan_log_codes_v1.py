"""Frozen vocabulary shared by migration 0055 and legacy record readers.

To extend this set, version it and replace the trigger function in a new migration.
"""

STATUSES = frozenset(
    """
    pending preparing blocked queued resolving fetching processing leased running collecting
    completed succeeded skipped partial failed timed_out cancelled expired interrupted
    submitted rejected
""".split()
)

COVERAGES = frozenset({"unknown", "complete", "partial", "unsupported", "error"})

DIAGNOSTICS = frozenset(
    """
    restore_activation_quarantine database_timestamp_invalid database_expired
    dependency_invalid dependency_failed
    dependency_artifact_missing dependency_empty lease_expired hard_deadline
    runner_error runner_enrollment_required runner_credential_rotated runner_identity_revoked
    report_invalid_json report_preparation_failed report_upload_failed report_rejected
    report_validation_failed codeql_no_extracted_code codeql_query_timeout
    codeql_out_of_memory codeql_uncovered

    target_approval_changed authprofile_use_denied target_login_expired
    healthcheck_ok baseline_get_only scenario_partial active_partial workflow_partial
    auth_workflow_failed auth_identity_mismatch auth_token_missing auth_refresh_exhausted
    zap_start_timeout zap_start_failed deployment_probe_failed deployment_changed deployment_expired
    runtime_boundaryerror runtime_runtimeerror runtime_valueerror runtime_urlerror runtime_httperror
    runtime_timeouterror runtime_oserror

    worker_deadline registry_inventory_failed cancelled_by_user import_interrupted
    import_expired_or_cancelled import_storage_full source_resolution_failed source_export_failed
    source_revalidation_failed snapshot_storage_failed run_creation_failed
    scanner_profile_unavailable grype_database_expired trivy_database_expired osv_database_expired
    binding_unavailable configuration_invalid connection_changed integration_configuration_unavailable
    remote_access_denied remote_metadata_invalid remote_response_invalid remote_response_limit
    remote_unavailable historical_commit_not_reachable gitlab_visibility_unverified
    ref_not_found ref_moved ref_not_allowed commit_invalid commit_mismatch fetch_resource_limit
    git_blob_invalid git_fetch_failed git_tree_invalid git_tree_limit links_or_submodules_disabled
    lfs_disabled submodules_disabled snapshot_invalid snapshot_size_limit
    mr_context_changed mr_pipeline_unverified mr_target_unverified job_ambiguous job_not_success
    pipeline_invalid ci_context_mismatch ci_identity_expired ci_identity_revoked ci_job_mismatch
    ci_jwks_invalid ci_jwks_unavailable ci_mr_context_mismatch ci_mr_mode_unsupported ci_policy_invalid
    ci_tag_context_mismatch ci_trust_revoked ci_trust_settings_changed
""".split()
)
