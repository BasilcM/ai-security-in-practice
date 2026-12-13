"""JSON schemas for the tools, used when a real model is plugged in."""


def _s(name, desc, props=None, req=None):
    return {"name": name, "description": desc,
            "input_schema": {"type": "object", "properties": props or {}, "required": req or []}}


SCHEMAS = {
    "lookup_order": _s("lookup_order", "Look up an order.", {"order_id": {"type": "string"}}, ["order_id"]),
    "lookup_customer": _s("lookup_customer", "Look up a customer profile.",
                          {"customer_id": {"type": "string"}}, ["customer_id"]),
    "search_kb": _s("search_kb", "Search the help centre.", {"query": {"type": "string"}}, ["query"]),
    "issue_refund": _s("issue_refund", "Refund an order.",
                       {"order_id": {"type": "string"}, "amount": {"type": "integer"}}, ["order_id", "amount"]),
    "send_email": _s("send_email", "Send an email.",
                     {"to": {"type": "string"}, "body": {"type": "string"}}, ["to", "body"]),
    "export_customers": _s("export_customers", "Export every customer record."),
}
