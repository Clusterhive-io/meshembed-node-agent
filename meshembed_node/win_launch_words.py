"""The launcher's closed word lists: the one place. The reader sees only these words; anything else shows as "other".

Sources (checked by tests/test_win_launch_words.py against the code): the launcher's own exceptions (JobRefused,
RightsRefused, EnvironmentNotClean), the duty's stop calls and reasons (serve_duty.py), and the daemon's gate words
(worker.py GATE_REASONS). The adapter's words are listed here too, so they need no second list."""

# the gate's words (worker.py GATE_REASONS, as sent by the daemon's gate)
GATE_WORDS = frozenset({"on_battery", "battery_low", "too_hot", "ram_cap", "owner_active", "idle_unknown", "busy",
                        "owner_memory"})

# why a start was refused (the launcher's exceptions and the first breath)
REFUSAL_WORDS = frozenset({
    "job_limit_not_set", "cpu_limit_not_set", "process_limit_not_set", "container_not_set", "assign_failed", "start_rate_limited",
    "rights_not_set", "rights_not_removed", "environment_not_clean",
    "server_not_started", "foreign_server_left_alone", "plan_expires_too_soon", "plan_replayed", "renewal_not_verified",
    "socket_folder_not_made", "socket_path_too_long", "runtime_sum_wrong", "model_sum_wrong", "model_too_big",
    "plan_refused",
    "cpu_unsupported", "worker_failed", "blocked_by_policy",   # the processor lacks AVX2 / FMA / F16C / BMI2 the build needs (auditor-3 08:19:21Z)
    "runtime_missing",                        # a file of the set taken away (a scanner, a hand): another cause than a changed one (auditor-3 02:10:08Z)
    # the envelope check's words (serve_plan.py PlanRejected)
    "serve_plan_type", "serve_plan_schema", "serve_plan_version", "serve_plan_model_sha", "serve_plan_draft_sha",
    "serve_plan_draft_is_model", "serve_plan_bounds", "serve_plan_times", "plan_envelope", "plan_expired",
    "plan_lifetime_too_long", "plan_not_for_this_node",
    # the same words as the Linux launcher's (serve_duty.py REFUSAL_REASONS keys): one word for one cause on both
    "limits_reconcile_failed", "model_disk_floor", "model_not_staged", "model_sha_mismatch",
    "model_staging_not_regular_or_not_owned", "split_serve_active",
    # the split plan's rejections (split_plan_verify.py), the same words as Linux
    "plan_coordinator_not_member", "plan_coordinator_range", "plan_envelope", "plan_expired", "plan_key_not_trusted", "plan_lifetime_too_long", "plan_not_for_this_node", "plan_ranges_not_assign", "plan_replayed", "plan_schema_expires_at", "plan_schema_header", "plan_schema_keys", "plan_schema_lanprobe_fields", "plan_schema_member_endpoint", "plan_schema_member_ip", "plan_schema_member_keys", "plan_schema_member_lan_addr", "plan_schema_member_layers", "plan_schema_member_memory", "plan_schema_member_node", "plan_schema_member_wg", "plan_schema_members", "plan_schema_model_sha", "plan_schema_n_layer", "plan_schema_ngl", "plan_schema_nonce", "plan_schema_placement", "plan_schema_plan_id", "plan_schema_runtime_set", "plan_schema_ts", "plan_signature_invalid",
    "other",
})

# why the server was stopped: the duty's reasons (serve_duty.py), the gate's, and the worker's own
STOP_WORDS = frozenset({
    "paused", "gate_unknown", "model_not_ticked", "plan_revoked", "plan_expired", "unit_plan_mismatch",
    "stopping_leftover", "shutdown",
    "replaced", "server_ended", "worker_failed",
    "inference_off", "serve_not_installed",      # the owner's switch and the set, as the Windows gate says them (auditor-3 19:59:51Z)
    "other",
}) | GATE_WORDS

# what the worker says about its own state, besides the last result
WORKER_WORDS = frozenset({"ok", "foreign_server_left_alone", "worker_failed", "clear_failed", "serve_thread_failed"})


# The sentence shown in the console for blocked_by_policy (auditor 01:51:53Z).
POLICY_SENTENCE = ("Windows or a security program on this computer did not let the chat program start. Nothing is broken, "
                   "and please do not switch any protection off for it. If somebody looks after this computer, tell them. "
                   "The machine goes on with its search work.")
