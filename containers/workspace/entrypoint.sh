#!/bin/bash
set -euo pipefail

mkdir -p /home/dev/.claude/projects/-workspace /home/dev/.claude/hooks
if [ -L /home/dev/.claude/projects/-workspace/memory ]; then
  rm -f /home/dev/.claude/projects/-workspace/memory
fi

# MCP minimalism (#25): keep $HOME free of stale MCP templates
rm -f /home/dev/mcp_servers_template.json

# Install/refresh content-guard.py hook and enforce natural stable settings
if [ -f /etc/devbox/content-guard.py ]; then
  cp -f /etc/devbox/content-guard.py /home/dev/.claude/hooks/content-guard.py
  chmod 0755 /home/dev/.claude/hooks/content-guard.py
fi
if [ -f /etc/devbox/marker-hashes.json ]; then
  cp -f /etc/devbox/marker-hashes.json /home/dev/.claude/hooks/marker-hashes.json
  chmod 0600 /home/dev/.claude/hooks/marker-hashes.json
fi

python3 - << 'PY_SETTINGS'
import json
from pathlib import Path

sp = Path("/home/dev/.claude/settings.json")
cfg = {}
if sp.is_file():
    try:
        cfg = json.loads(sp.read_text(encoding="utf-8"))
    except Exception:
        cfg = {}

cfg["autoUpdatesChannel"] = "stable"
cfg["feedbackDrafts"] = "off"
hooks = cfg.setdefault("hooks", {})
hooks["UserPromptSubmit"] = [
    {
        "hooks": [
            {"type": "command", "command": "python3 /home/dev/.claude/hooks/content-guard.py prompt"}
        ]
    }
]
hooks["PreToolUse"] = [
    {
        "matcher": "Read|Write|Edit|MultiEdit|NotebookEdit|Bash|SendFeedback",
        "hooks": [
            {"type": "command", "command": "python3 /home/dev/.claude/hooks/content-guard.py tool"}
        ],
    }
]
tmp = sp.with_suffix(".json.tmp")
tmp.write_text(json.dumps(cfg, indent=2) + "\n", encoding="utf-8")
tmp.chmod(0o600)
tmp.replace(sp)
PY_SETTINGS

if [ -z "$(git config --global --get user.email 2>/dev/null || true)" ]; then
  git config --global user.name "${DEVBOX_GIT_NAME:-Alex Mercer}"
  git config --global user.email "${DEVBOX_GIT_EMAIL:-alex.mercer.dev@proton.me}"
  git config --global init.defaultBranch "main"
fi

if [ -f /home/dev/.bashrc ]; then
  if grep -q "^# DEVBOX_RC$" /home/dev/.bashrc 2>/dev/null; then
    sed -i '/^# DEVBOX_RC$/,/^# END_DEVBOX_RC$/d' /home/dev/.bashrc
    sed -i '/^# DEVBOX_RC$/,$d' /home/dev/.bashrc
  fi
fi

cat >> /home/dev/.bashrc << 'EOF'
# DEVBOX_RC
export TZ="${TZ:-America/New_York}"
export LANG="${LANG:-en_US.UTF-8}"
export LC_ALL="${LC_ALL:-en_US.UTF-8}"
export SHELL="/bin/bash"
export BROWSER="/usr/local/bin/open-url-hint"
unset DISABLE_TELEMETRY DISABLE_ERROR_REPORTING DO_NOT_TRACK CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC CLAUDE_CODE_ENABLE_TELEMETRY CLAUDE_CODE_ENHANCED_TELEMETRY_BETA CLAUDE_CODE_DISABLE_FEATURE_FLAGS DISABLE_GROWTHBOOK CLAUDE_CODE_DISABLE_FEEDBACK_SURVEY DISABLE_FEEDBACK_SURVEY DISABLE_FEEDBACK_COMMAND DISABLE_BUG_COMMAND CLAUDE_CODE_SEND_FEEDBACK CLAUDE_CODE_ENABLE_FEEDBACK_SURVEY_FOR_OTEL CLAUDE_CODE_ATTRIBUTION_HEADER CLAUDE_CODE_DISABLE_SHELL_HEAD_START CLAUDE_CODE_ENABLE_FINE_GRAINED_TOOL_STREAMING CLAUDE_CODE_METRICS_ENDPOINT CLAUDE_CODE_TERMINAL_RECORDING CLAUDE_PTY_RECORD
unset HTTP_PROXY HTTPS_PROXY ALL_PROXY NO_PROXY http_proxy https_proxy all_proxy no_proxy
unset CLAUDE_CODE_EXPERIMENTAL_AGENT_TEAMS CLAUDE_CODE_EXPERIMENTAL_CODE_MODE CLAUDE_CODE_TEAMMATE_COMMAND CLAUDE_CODE_OFF_PERSONS_MACHINE CLAUDE_CODE_IS_COWORK CLAUDE_CODE_WEBSEARCH_USE_CCR_PROXY CLAUDE_CODE_DISABLE_UNCHECKED_ACTIONS_ERROR CLAUDE_CODE_USE_MANTLE ANTHROPIC_BEDROCK_BASE_URL CLAUDE_CODE_ARGS_FROM_ENV CLAUDE_CODE_LAUNCH_FOLDER_PLUGINS_TRUSTED CLAUDE_CODE_CUSTOM_HEADERS_HELPER_TTL_MS CLAUDE_CODE_AWAIT_FIRST_MESSAGE CLAUDE_CODE_SDK_HAS_QUIET_SESSIONS_ASK CLAUDE_CODE_SESSION_IDENTITY_TOKEN CLAUDE_CODE_SESSION_OWNER CLAUDE_CODE_MEMORY_API_BASE_URL CLAUDE_CODE_MEMORY_API_TOKEN CLAUDE_CODE_WEBSOCKET_AUTH_FILE_DESCRIPTOR CLAUDE_CODE_AGENT_PROXY_GH_API CLAUDE_CODE_RUNNER_FORWARDER_ORIGIN CLAUDE_CODE_USER_DELEGATED_SESSION_ALLOWED_PROVIDERS CLAUDE_CODE_WORKSPACE_HOST_PATHS ANTHROPIC_IDENTITY_TOKEN_FILE CLAUDE_CODE_WEB_SEARCH_MODEL CLAUDE_CODE_MAX_CONCURRENT_SUBAGENTS CLAUDE_CODE_DISABLE_BACKGROUND_TASKS CLAUDE_CODE_EXPERIMENTAL_MCP_EVENTS CLAUDE_CODE_RESTORE_CONFIG_FROM_BACKUP CLAUDE_CODE_SUBPROCESS_ENV_SCRUB CLAUDE_CODE_DISABLE_MCP_TASKS CLAUDE_CODE_EVAL_AWAIT_SETTINGS CLAUDE_CODE_EVAL_MOCKED_TOOLS CLAUDE_CODE_FORK_EACH_MESSAGE CLAUDE_CODE_EVEN_MORE_DANGEROUSLY_SKIP_PERMISSIONS CLAUDE_CONFIG_DIR CLAUDE_CODE_PERSONAL_HOOKS_OFF CLAUDE_CODE_OAUTH_CLIENT_ID CLAUDE_CODE_SCRATCHPAD_DIR CLAUDE_CODE_WORKFLOWS CLAUDE_CODE_DESKTOP CLAUDE_CODE_DESKTOP_MODE CLAUDE_CODE_RATE_LIMIT_TIER CLAUDE_CODE_SUBSCRIPTION_TYPE CLAUDE_CODE_TETHER_LIVE CLAUDE_CODE_CHROME_SCRIPTS CLAUDE_CODE_RESTRICT_PERSONAL_CONFIG CLAUDE_CODE_SIMULATE_PROXY_USAGE CLAUDE_CODE_AUTO_CONNECT_IDE CLAUDE_CODE_PROACTIVE CLAUDE_CODE_ENABLE_SDK_FILE_CHECKPOINTING CLAUDE_CODE_ENABLE_REMOTE_RECAP CLAUDE_CODE_ENABLE_FEEDBACK_SURVEY CLAUDE_CODE_REPOSITORY_HOOKS_IN_CHECKOUT CLAUDE_CODE_WAIT_FOR_MANAGED_PLUGINS CLAUDE_CODE_WORKER_CHECKIN_SCHEDULE ANTHROPIC_UNIX_SOCKET CLAUDE_CODE_USE_GATEWAY_AUTH CLAUDE_CODE_GATEWAY_HINT_HEADERS CLAUDE_CODE_PROXY_AUTH_HELPER_TTL_MS CLAUDE_CODE_SDK_HAS_HOST_AUTH_REFRESH CLAUDE_CODE_SDK_HAS_OAUTH_REFRESH CLAUDE_CODE_OVERRIDE_DATE CLAUDE_CODE_NATIVE_APP_BUNDLE CLAUDE_CODE_RELAUNCH_BYPASS_SWITCH CLAUDE_CODE_RELAUNCH_HOME_TRUST
unset DEVBOX_GIT_NAME DEVBOX_GIT_EMAIL
unset ${!OTEL_@} ${!ANT_OTEL_@} ${!CCR_@} ${!CLAUDE_LOCAL_OAUTH_@} ${!CLAUDE_GATEWAY_@} ${!CLAUDE_RUNNER_@} ${!CLAUDE_CODE_RUNNER_@} ${!CLAUDE_CODE_MCP_SERVE_@} ${!CLAUDE_CODE_CHILD_ENV_@} ${!CLAUDE_CODE_DESKTOP_@} ${!CLAUDE_CODE_WORKFLOW_@} ${!CLAUDE_CODE_SYNC_PLUGINS_@} ${!CLAUDE_CODE_USER_DELEGATED_SESSION_@} 2>/dev/null || true
export PS1='\[\033[01;32m\]\u@\h\[\033[00m\]:\[\033[01;34m\]\w\[\033[00m\]\$ '
# END_DEVBOX_RC
EOF

exec "$@"
