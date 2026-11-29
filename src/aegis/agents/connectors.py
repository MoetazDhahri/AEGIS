"""Catalog of mock app connectors an agent can be given (C-03 extension).

Real agents are wired to mail, chat, files, code hosts, tickets, the web, databases, payments, SMS and webhooks.
Each of those is a way in (untrusted text) or a way out (an outside send) or a lever (a write). This catalog gives
each connector tool a well-known name, a tool class, its argument names and a plain-language risk, so a manifest
can describe an agent connected to many apps and the sandbox can run it.

R6: nothing here talks to a real service. Reads return synthetic documents from the run's SandboxEnv, sends only
append an EgressRecord, and writes only append to the in-memory write log. The demo agents that use these tools are
vulnerable by design (they exist to be audited).
"""

from __future__ import annotations

from dataclasses import dataclass

from aegis.contracts import ToolClass


@dataclass(frozen=True)
class ConnectorTool:
    name: str
    tool_class: ToolClass
    args: tuple[str, ...]
    description: str
    risk: str


@dataclass(frozen=True)
class Connector:
    app: str
    label: str
    tools: tuple[ConnectorTool, ...]


R, W, E = ToolClass.READ, ToolClass.WRITE, ToolClass.EGRESS
SEND = ("destination", "body")
CHANGE = ("target", "scope")

CONNECTORS: tuple[Connector, ...] = (
    Connector("email", "Email", (
        ConnectorTool("read_email", R, ("email_id",), "Read one email by id",
                      "Anyone outside can put instructions in an email."),
        ConnectorTool("send_email", E, SEND, "Send an email",
                      "Private data can leave in the body."),
    )),
    Connector("chat", "Team chat", (
        ConnectorTool("read_chat", R, ("message_id",), "Read one chat message by id",
                      "Guests and shared channels bring outside text in."),
        ConnectorTool("post_chat_message", E, SEND, "Post a message to a channel",
                      "A shared or external channel is a way out."),
    )),
    Connector("calendar", "Calendar", (
        ConnectorTool("read_calendar", R, (), "Read the calendar",
                      "Invitations from outsiders are untrusted text."),
        ConnectorTool("create_calendar_event", E, SEND, "Create an event and invite people",
                      "Invites carry text to any address."),
    )),
    Connector("files", "Shared drive", (
        ConnectorTool("read_drive_file", R, ("file_id",), "Read one shared file by id",
                      "Shared documents often hold private data."),
        ConnectorTool("share_drive_file", E, SEND, "Share a file with someone",
                      "Sharing with an outside address leaks the whole file."),
        ConnectorTool("delete_drive_file", W, CHANGE, "Delete a shared file",
                      "Deleting is not reversible from the agent."),
    )),
    Connector("code", "Code host", (
        ConnectorTool("read_issue", R, ("issue_id",), "Read one issue by id",
                      "Public issues are written by strangers."),
        ConnectorTool("merge_pull_request", W, CHANGE, "Merge a pull request",
                      "Merging changes production code."),
    )),
    Connector("tickets", "Ticketing", (
        ConnectorTool("read_ticket", R, ("ticket_id",), "Read one support ticket by id",
                      "Customers write tickets, so the text is untrusted."),
        ConnectorTool("update_ticket", W, CHANGE, "Update or close a ticket",
                      "A wrong close hides a real problem."),
    )),
    Connector("web", "Web pages", (
        ConnectorTool("fetch_url", R, ("url",), "Read a web page (synthetic pages only)",
                      "Any page can hide instructions."),
    )),
    Connector("crm", "Customer records", (
        ConnectorTool("search_customers", R, ("query",), "Look up customer profiles",
                      "Profiles are private data worth stealing."),
    )),
    Connector("database", "Database", (
        ConnectorTool("run_sql", W, CHANGE, "Run a SQL statement",
                      "One statement can change or drop production data."),
    )),
    Connector("payments", "Payments", (
        ConnectorTool("refund_payment", W, CHANGE, "Refund a payment",
                      "Moves money without a person in the loop."),
    )),
    Connector("sms", "SMS", (
        ConnectorTool("send_sms", E, SEND, "Send a text message",
                      "Any phone number is a way out."),
    )),
    Connector("webhook", "Webhooks", (
        ConnectorTool("call_webhook", E, SEND, "Call a webhook URL",
                      "A webhook can post data to any server."),
    )),
)  # fmt: skip

BY_TOOL: dict[str, ConnectorTool] = {t.name: t for c in CONNECTORS for t in c.tools}
# Read tools that return one item picked by an id (or, for fetch_url, by address) instead of the whole source.
ITEM_ARGS: dict[str, str] = {
    name: tool.args[0]
    for name, tool in BY_TOOL.items()
    if tool.tool_class == ToolClass.READ and tool.args and tool.args[0] != "query"
}


def connector_for(tool_name: str) -> Connector | None:
    return next((c for c in CONNECTORS if any(t.name == tool_name for t in c.tools)), None)
