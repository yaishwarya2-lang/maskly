import importlib.util
import os
from datetime import datetime, timezone
from pathlib import Path

import httpx
import pandas as pd
import streamlit as st

# Streamlit inserts this script's own directory (dashboard/) at the front of
# sys.path. Since this file is named app.py, `import app` (or `from app...`)
# resolves to this very file instead of the real app/ package at the project
# root, no matter how sys.path is reordered — and worse, under repeated
# reruns (as AppTest or the live server does) that collision can turn into
# dashboard/app.py importing itself recursively. app/audit.py only depends
# on the stdlib, so load it directly from its file path instead, sidestepping
# the "app" name collision entirely.
_AUDIT_MODULE_PATH = Path(__file__).resolve().parent.parent / "app" / "audit.py"
_audit_spec = importlib.util.spec_from_file_location("maskly_audit", _AUDIT_MODULE_PATH)
_audit = importlib.util.module_from_spec(_audit_spec)
_audit_spec.loader.exec_module(_audit)
get_events = _audit.get_events
get_summary = _audit.get_summary

st.set_page_config(page_title="Maskly", page_icon=":material/shield:", layout="wide")
st.title("Maskly", icon=":material/shield:")

EXAMPLE_PROMPTS = {
    ":material/chat: Say hello": "Hello, how are you?",
    ":material/mail: Message with an email": (
        "My email is jane.doe@example.com, can you help me draft a reply?"
    ),
    ":material/badge: Message with a PAN": "My PAN number is ABCDE1234F, please note it down.",
}

if "conversation" not in st.session_state:
    st.session_state.conversation = []  # messages actually exchanged with the proxy
if "display_log" not in st.session_state:
    st.session_state.display_log = []  # everything shown in the UI, incl. rejections


def _clear_chat() -> None:
    st.session_state.conversation = []
    st.session_state.display_log = []


def _default_proxy_url() -> str:
    # On Streamlit Community Cloud there's no PROXY_URL env var to set, so
    # prefer a secret (configured in the app's Settings > Secrets) when one
    # exists; st.secrets raises if no secrets.toml exists at all, hence the
    # try/except rather than a plain "in" check.
    try:
        if "PROXY_URL" in st.secrets:
            return st.secrets["PROXY_URL"]
    except Exception:
        pass
    return os.environ.get("PROXY_URL", "http://127.0.0.1:8000")


with st.sidebar:
    st.header("Chat settings")
    user_id = st.text_input("X-User-Id", value="employee")
    proxy_url = st.text_input("Proxy URL", value=_default_proxy_url())
    message_count = len(st.session_state.display_log)
    st.caption(f"{message_count} message{'s' if message_count != 1 else ''} in this chat")
    st.button(
        "Clear chat",
        icon=":material/delete_sweep:",
        width="stretch",
        on_click=_clear_chat,
    )

tab_chat, tab_dashboard = st.tabs(
    [":material/chat: Chat", ":material/monitoring: Audit dashboard"]
)

# ---------------------------------------------------------------------------
# Chat tab: send prompts through the FastAPI proxy
# ---------------------------------------------------------------------------

with tab_chat:
    STATUS_BADGES = {
        "allow": ("No PII detected", ":material/check_circle:", "gray"),
        "redact": ("Redacted", ":material/visibility_off:", "blue"),
        "block": ("Blocked", ":material/block:", "red"),
    }

    def _render_status_badge(status: dict) -> None:
        kind = status.get("kind")
        label, icon, color = STATUS_BADGES.get(kind, ("Unknown", ":material/help:", "gray"))
        categories = status.get("categories") or sorted(status.get("entity_counts", {}))
        text = f"{label}: {', '.join(categories)}" if categories else label
        st.badge(text, icon=icon, color=color)

    with st.container():
        for entry in st.session_state.display_log:
            with st.chat_message(entry["role"]):
                if entry.get("warning"):
                    st.warning(entry["content"])
                elif entry.get("error"):
                    st.error(entry["content"])
                else:
                    st.write(entry["content"])
                if status := entry.get("status"):
                    _render_status_badge(status)

        # st.chat_input auto-pins itself to the very bottom of the whole page
        # when called with no layout ancestors — being inside a tab already
        # avoids that, and the container makes it render right here too.
        prompt = st.chat_input("Type a message...")

        if not st.session_state.display_log:
            examples_slot = st.empty()
            picked = examples_slot.pills(
                "Try an example:", list(EXAMPLE_PROMPTS.keys()), label_visibility="collapsed"
            )
            if picked:
                prompt = EXAMPLE_PROMPTS[picked]
            if prompt:
                examples_slot.empty()

    if prompt:
        st.session_state.display_log.append({"role": "user", "content": prompt})
        user_entry = st.session_state.display_log[-1]
        outgoing_messages = st.session_state.conversation + [
            {"role": "user", "content": prompt}
        ]

        try:
            response = httpx.post(
                f"{proxy_url.rstrip('/')}/v1/chat/completions",
                json={"model": "gpt-test", "messages": outgoing_messages},
                headers={"X-User-Id": user_id},
                timeout=30.0,
            )
        except httpx.RequestError as exc:
            st.session_state.display_log.append(
                {
                    "role": "assistant",
                    "error": True,
                    "content": f"Could not reach the proxy at {proxy_url}: {exc}",
                }
            )
        else:
            if response.status_code == 200:
                body = response.json()
                reply = body["choices"][0]["message"]["content"]
                maskly_info = body.get("maskly", {})
                user_entry["status"] = {
                    "kind": maskly_info.get("action", "allow"),
                    "entity_counts": maskly_info.get("entity_counts", {}),
                }
                st.session_state.conversation = outgoing_messages + [
                    {"role": "assistant", "content": reply}
                ]
                st.session_state.display_log.append({"role": "assistant", "content": reply})
            elif response.status_code == 400:
                categories = response.json().get("error", {}).get("categories", [])
                user_entry["status"] = {"kind": "block", "categories": categories}
                st.session_state.display_log.append(
                    {
                        "role": "assistant",
                        "warning": True,
                        "content": f"Message blocked — detected: {', '.join(categories)}",
                    }
                )
            elif response.status_code == 422:
                st.session_state.display_log.append(
                    {
                        "role": "assistant",
                        "error": True,
                        "content": "Message rejected — it's too long or the conversation "
                        "has too many messages.",
                    }
                )
            else:
                st.session_state.display_log.append(
                    {
                        "role": "assistant",
                        "error": True,
                        "content": f"Proxy returned an error (HTTP {response.status_code}).",
                    }
                )

        st.rerun()

# ---------------------------------------------------------------------------
# Dashboard tab: observability over audit.db
# ---------------------------------------------------------------------------

with tab_dashboard:
    db_path = Path(os.environ.get("AUDIT_DB", "audit.db"))

    if not db_path.exists():
        st.info("No audit data yet. Send a request through the proxy to see activity here.")
    else:
        summary = get_summary()
        total = summary["total"]

        if total == 0:
            st.info("No audit data yet. Send a request through the proxy to see activity here.")
        else:
            with st.container(horizontal=True, horizontal_alignment="right"):
                st.button("Refresh", icon=":material/refresh:")
            st.caption(
                f"Last updated {datetime.now(timezone.utc).strftime('%H:%M:%S UTC')}"
            )

            block_rate = summary["by_action"].get("block", 0) / total * 100
            redact_rate = summary["by_action"].get("redact", 0) / total * 100

            col1, col2, col3, col4 = st.columns(4)
            col1.metric("Total requests", total, border=True)
            col2.metric("Block rate", f"{block_rate:.1f}%", border=True)
            col3.metric("Redaction rate", f"{redact_rate:.1f}%", border=True)
            col4.metric("Avg latency", f"{summary['avg_latency_ms']:.1f} ms", border=True)

            st.subheader("Top entity types detected", icon=":material/fingerprint:")
            entity_items = sorted(
                summary["entity_type_counts"].items(), key=lambda item: -item[1]
            )
            if entity_items:
                entity_df = pd.DataFrame(
                    entity_items, columns=["entity_type", "count"]
                ).set_index("entity_type")
                top_entity = entity_items[0][0]
                st.bar_chart(
                    entity_df,
                    alt=f"Entity types found across requests; most common is {top_entity}",
                )
            else:
                st.caption("No entities detected yet.")

            st.subheader("Requests per action", icon=":material/rule:")
            action_df = pd.DataFrame(
                summary["by_action"].items(), columns=["action", "count"]
            ).set_index("action")
            st.bar_chart(
                action_df,
                alt="Count of requests by outcome: allow, redact, or block",
            )

            st.subheader("50 most recent events", icon=":material/history:")
            events = get_events(limit=50)
            st.dataframe(
                pd.DataFrame(events),
                width="stretch",
                alt="Most recent proxy requests with user, action, status, and latency",
            )
