import os
from datetime import datetime, timezone
from pathlib import Path

import httpx
import pandas as pd
import streamlit as st

st.set_page_config(page_title="Maskly", page_icon=":material/shield:", layout="wide")
st.title("Maskly", icon=":material/shield:")
st.caption(
    "Catches emails, phone numbers, PAN/Aadhaar, card numbers, and API keys in "
    "your chat messages, and redacts or blocks them before they reach the model."
)

TAB_LABELS = [":material/chat: Chat", ":material/monitoring: Audit dashboard"]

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


def _go_to_audit_dashboard() -> None:
    st.session_state["active_tab"] = TAB_LABELS[1]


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


def _fetch_summary(proxy_url: str) -> dict | None:
    # The audit log is written by the proxy process to its own local SQLite
    # file, which this dashboard (often a separate host, e.g. Streamlit
    # Community Cloud) can't read directly — so ask the proxy for it over
    # HTTP instead, the same way the chat tab already talks to it.
    try:
        response = httpx.get(f"{proxy_url.rstrip('/')}/audit/summary", timeout=10.0)
        response.raise_for_status()
    except httpx.HTTPError:
        return None
    return response.json()


def _fetch_events(proxy_url: str, limit: int = 50) -> list[dict]:
    response = httpx.get(
        f"{proxy_url.rstrip('/')}/audit/events", params={"limit": limit}, timeout=10.0
    )
    response.raise_for_status()
    return response.json()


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

tab_chat, tab_dashboard = st.tabs(TAB_LABELS, key="active_tab", on_change="rerun")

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

    with st.container(border=True, horizontal=True, vertical_alignment="center"):
        st.markdown(
            ":material/monitoring: **Curious what Maskly caught?** Every redaction "
            "and block from this chat is logged live."
        )
        st.button(
            "View audit dashboard",
            icon=":material/arrow_forward:",
            type="primary",
            on_click=_go_to_audit_dashboard,
        )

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
    summary = _fetch_summary(proxy_url)

    if summary is None:
        st.warning(f"Could not reach the proxy at {proxy_url} for audit data.")
    elif summary["total"] == 0:
        st.info("No audit data yet. Send a request through the proxy to see activity here.")
    else:
        total = summary["total"]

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
        events = _fetch_events(proxy_url, limit=50)
        st.dataframe(
            pd.DataFrame(events),
            width="stretch",
            alt="Most recent proxy requests with user, action, status, and latency",
        )

        st.subheader("Detector eval (Phase 5)", icon=":material/science:")
        st.caption(
            "Benchmarked against a synthetic dataset of 130 known PII / "
            "look-alike / evasion cases."
        )
        eval_report_path = Path(__file__).resolve().parent.parent / "eval" / "results_regex.md"
        if eval_report_path.exists():
            with st.expander("View latest eval report (regex detector)"):
                st.markdown(eval_report_path.read_text(encoding="utf-8"))
        else:
            st.caption("No eval report found — run `python -m eval.run_eval --detector regex`.")
