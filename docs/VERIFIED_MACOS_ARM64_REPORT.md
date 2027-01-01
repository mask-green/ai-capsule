# AI Capsule — Reproducible Security Verification Report

- **Verdict:** `PASS`
- **Completeness:** `FULL (offline + live 5-container Docker fault-injection lab)`
- **Exit Code Semantics:** `0 = PASS (full)`, `1 = FAIL`, `2 = PARTIAL (incomplete / --offline-only)`
- **Generated:** `2027-01-01 03:21:01 UTC`
- **Git Revision:** `41c5136334bf`
- **Host OS:** `macOS 27.2.1 (arm64)`
- **Python Runtime:** `Python 3.14.7`
- **Docker Engine:** `29.10.1 (linux/arm64)`
- **Gateway Xray Binary:** `Xray 26.11.9 (Xray, Penetrates Everything.) 676eaf6 (go1.27.3 linux/arm64)`
- **Redaction Guarantee:** Zero secrets, OAuth tokens, hostnames, usernames, or real egress IPs are recorded in this report.

## Summary Matrix

| Stage | Scope | Status |
| :--- | :--- | :---: |
| Static Shell & Python Lint (`make lint`) | Syntax & bytecode validation | `PASS` |
| Offline Unit & Red-Team Bypass Matrix | 36/36 assertions (32.885s) | `PASS` |
| Hermetic Docker Kill-Switch Lab (`tests/hermetic_killswitch_audit.sh`) | 8/8 observable netns & fault-injection scenarios | `PASS` |

## Observable Scenario Output

### Static Shell & Python Lint (`make lint`) (`exit=0`)
```text
bash -n bin/capsule-us bin/capsule-us-browser bin/capsule-us-daily-audit \
		containers/workspace/claude-cli-guard containers/workspace/entrypoint.sh \
		containers/workspace/open-url-hint relay/ip-pin-watchdog.sh \
		tests/e2e_and_killswitch.sh tests/hermetic_killswitch_audit.sh tests/demo_sandbox.sh
sh -n containers/gateway/entrypoint.sh containers/tproxy/entrypoint.sh
python3 -m py_compile containers/workspace/content-guard.py \
		scripts/generate_gateway_config.py scripts/init_identity.py \
		scripts/diff_cli_flags.py scripts/run_security_test.py \
		tests/test_guards.py tests/test_redteam_adversarial.py
```

### Offline Unit & Red-Team Bypass Matrix (`exit=0`)
```text
test_clean_english_prompt_passes_in_daytime (test_guards.ContentGuardTests.test_clean_english_prompt_passes_in_daytime) ... ok
test_cli_guard_blocks_existence_flags_and_headless_args (test_guards.ContentGuardTests.test_cli_guard_blocks_existence_flags_and_headless_args) ... ok
test_cyrillic_and_unicode_escape_blocked (test_guards.ContentGuardTests.test_cyrillic_and_unicode_escape_blocked) ... ok
test_daily_audit_offline_skip_and_auth_expired_calm_state (test_guards.ContentGuardTests.test_daily_audit_offline_skip_and_auth_expired_calm_state) ... ok
test_documented_test_counts_match_suite_discovery (test_guards.ContentGuardTests.test_documented_test_counts_match_suite_discovery) ... ok
test_fresh_clone_init_and_accidental_dir_recovery (test_guards.ContentGuardTests.test_fresh_clone_init_and_accidental_dir_recovery) ... ok
test_gateway_generator_and_symbol_unpacker (test_guards.ContentGuardTests.test_gateway_generator_and_symbol_unpacker) ... ok
test_gateway_generator_rejects_hostname_and_malformed_reality_key (test_guards.ContentGuardTests.test_gateway_generator_rejects_hostname_and_malformed_reality_key) ... ok
test_host_paths_tlds_and_salted_hashes_blocked (test_guards.ContentGuardTests.test_host_paths_tlds_and_salted_hashes_blocked) ... ok
test_init_identity_generates_machine_id_and_salted_hashes (test_guards.ContentGuardTests.test_init_identity_generates_machine_id_and_salted_hashes) ... ok
test_nested_headless_and_self_tamper_blocked (test_guards.ContentGuardTests.test_nested_headless_and_self_tamper_blocked) ... ok
test_night_window_blocks_without_override_and_allows_night_ok (test_guards.ContentGuardTests.test_night_window_blocks_without_override_and_allows_night_ok) ... ok
test_png_attachment_metadata_inspection (test_guards.ContentGuardTests.test_png_attachment_metadata_inspection) ... ok
test_repository_english_only_and_stage_next_docker_arg_order (test_guards.ContentGuardTests.test_repository_english_only_and_stage_next_docker_arg_order) ... ok
test_ru_dialog_policy_allows_prompt_but_blocks_code_and_markers (test_guards.ContentGuardTests.test_ru_dialog_policy_allows_prompt_but_blocks_code_and_markers) ... ok
test_safe_commands_not_false_positived (test_guards.ContentGuardTests.test_safe_commands_not_false_positived) ... ok
test_slash_commands_and_settings_overrides_blocked (test_guards.ContentGuardTests.test_slash_commands_and_settings_overrides_blocked) ... ok
test_supply_chain_digest_and_sha_pins_in_dockerfiles_and_ci (test_guards.ContentGuardTests.test_supply_chain_digest_and_sha_pins_in_dockerfiles_and_ci) ... ok
test_attack_01_symlink_aliasing_to_credentials_and_mcp (test_redteam_adversarial.RedTeamAdversarialTests.test_attack_01_symlink_aliasing_to_credentials_and_mcp) ... ok
test_attack_02_shell_wildcard_and_etc_devbox_exfiltration (test_redteam_adversarial.RedTeamAdversarialTests.test_attack_02_shell_wildcard_and_etc_devbox_exfiltration) ... ok
test_attack_03_png_ztxt_compressed_smuggling_and_decompression_bomb (test_redteam_adversarial.RedTeamAdversarialTests.test_attack_03_png_ztxt_compressed_smuggling_and_decompression_bomb) ... ok
test_attack_04_jpeg_app1_and_webp_xmp_smuggling_vs_entropy_pixels (test_redteam_adversarial.RedTeamAdversarialTests.test_attack_04_jpeg_app1_and_webp_xmp_smuggling_vs_entropy_pixels) ... ok
test_attack_05_git_config_rce_and_remote_linkage_in_airlock (test_redteam_adversarial.RedTeamAdversarialTests.test_attack_05_git_config_rce_and_remote_linkage_in_airlock) ... ok
test_attack_06_env_args_injection_and_existence_overrides (test_redteam_adversarial.RedTeamAdversarialTests.test_attack_06_env_args_injection_and_existence_overrides) ... ok
test_attack_07_socks5_quickstart_mode_and_partial_auth_rejection (test_redteam_adversarial.RedTeamAdversarialTests.test_attack_07_socks5_quickstart_mode_and_partial_auth_rejection) ... ok
test_attack_08_prompt_bang_bypass_and_nested_real_binary (test_redteam_adversarial.RedTeamAdversarialTests.test_attack_08_prompt_bang_bypass_and_nested_real_binary) ... ok
test_attack_09_compose_static_privilege_socket_and_ipv6_invariants (test_redteam_adversarial.RedTeamAdversarialTests.test_attack_09_compose_static_privilege_socket_and_ipv6_invariants) ... ok
test_attack_10_unicode_homoglyphs_zero_width_and_subshell_nesting (test_redteam_adversarial.RedTeamAdversarialTests.test_attack_10_unicode_homoglyphs_zero_width_and_subshell_nesting) ... ok
test_attack_11_unix_socket_proxy_tls_and_ca_cert_env_matrix (test_redteam_adversarial.RedTeamAdversarialTests.test_attack_11_unix_socket_proxy_tls_and_ca_cert_env_matrix) ... ok
test_attack_12_git_worktree_pointer_and_dirty_commit_log_in_airlock (test_redteam_adversarial.RedTeamAdversarialTests.test_attack_12_git_worktree_pointer_and_dirty_commit_log_in_airlock) ... ok
test_attack_13_doctor_diagnostic_runs_cleanly_without_live_tokens (test_redteam_adversarial.RedTeamAdversarialTests.test_attack_13_doctor_diagnostic_runs_cleanly_without_live_tokens) ... ok
test_attack_14_incomplete_run_marked_partial_and_docker_cleanup_label_scoped (test_redteam_adversarial.RedTeamAdversarialTests.test_attack_14_incomplete_run_marked_partial_and_docker_cleanup_label_scoped) ... ok
test_attack_15_age_encrypted_backup_restore_roundtrip_and_tamper_abort (test_redteam_adversarial.RedTeamAdversarialTests.test_attack_15_age_encrypted_backup_restore_roundtrip_and_tamper_abort) ... ok
test_attack_16_swap_next_rolls_back_automatically_on_failed_post_swap_audit (test_redteam_adversarial.RedTeamAdversarialTests.test_attack_16_swap_next_rolls_back_automatically_on_failed_post_swap_audit) ... ok
test_attack_17_diagnostic_report_redacts_secrets_tokens_paths_and_public_ips (test_redteam_adversarial.RedTeamAdversarialTests.test_attack_17_diagnostic_report_redacts_secrets_tokens_paths_and_public_ips) ... ok

----------------------------------------------------------------------
Ran 36 tests in 32.885s

OK
```

### Hermetic Docker Kill-Switch Lab (`tests/hermetic_killswitch_audit.sh`) (`exit=0`)
```text
PASS [01]: Dual IPv4/IPv6 nftables policy-drop & TCP MSS=1360 active across internal-only netns
PASS [02]: Workspace runs at UID 501, CapEff=0, NoNewPrivs=1, 0 docker.sock, SOCK_RAW blocked
PASS [03]: Transparent shared-netns TPROXY routed raw TCP through gateway SOCKS5 with zero *_PROXY vars
PASS [04]: Single-IP nftables pin blocked SSRF (169.254.169.254) and direct gateway/workspace TCP to rogue WAN host
PASS [05]: Live SOCK_DGRAM UDP canary (ports 53/5300/5353/4430: 0 hits on WAN), IPv6 block & TLD sinkhole verified
PASS [06]: Fault Injection A (pkill xray in gateway while NICs UP): 0 packet escape + clean recovery
PASS [07]: Fault Injection B (pkill xray in tproxy while NICs UP): 0 packet escape
PASS [08]: In-container CLI guard blocked headless flags, ARGS_FROM_ENV, UNIX socket, *_PROXY, and piped non-TTY stdin

=== ALL 8 HERMETIC DOCKER BOUNDARY & KILL-SWITCH FAULT-INJECTION TESTS PASSED ===
```
