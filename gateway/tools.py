"""Tool catalog: what each tool is, how risky it is, and what arguments it accepts.

Effect classes:
  read         -> no state change; passes through if policy allows
  write        -> state change that can be reversed; may need approval over a threshold
  destructive  -> irreversible (cancellation, bulk data leaving the system); always needs approval
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Callable

from .backends import Store

READ, WRITE, DESTRUCTIVE = "read", "write", "destructive"
EFFECTS = (READ, WRITE, DESTRUCTIVE)

CUSTOMER_ID = {"type": "string", "pattern": "^C[0-9]{4}$"}
RESERVATION_ID = {"type": "string", "pattern": "^R[0-9]{4}$"}
DATE = {"type": "string", "pattern": "^[0-9]{4}-[0-9]{2}-[0-9]{2}$"}
REGION = {"type": "string", "enum": ["west", "east"]}


@dataclass(frozen=True)
class ToolSpec:
    name: str
    description: str
    effect: str
    input_schema: dict
    handler: Callable[..., Any]
    region_of: Callable[[dict], str | None]

    def run(self, args: dict) -> Any:
        return self.handler(**args)


def _schema(properties: dict, required: list[str]) -> dict:
    return {
        "type": "object",
        "properties": properties,
        "required": required,
        "additionalProperties": False,
    }


def build_registry(store: Store) -> dict[str, ToolSpec]:
    specs = [
        ToolSpec(
            name="lookup_customer",
            description="Fetch a guest profile by customer id. Contact details are redacted in the response.",
            effect=READ,
            input_schema=_schema({"customer_id": CUSTOMER_ID}, ["customer_id"]),
            handler=store.lookup_customer,
            region_of=lambda a: store.customer_region(a["customer_id"]),
        ),
        ToolSpec(
            name="issue_refund",
            description="Refund an amount (USD) to a guest's original payment method.",
            effect=WRITE,
            input_schema=_schema(
                {
                    "customer_id": CUSTOMER_ID,
                    "amount": {"type": "number", "exclusiveMinimum": 0, "maximum": 100000},
                    "reason": {"type": "string", "minLength": 3, "maxLength": 280},
                },
                ["customer_id", "amount", "reason"],
            ),
            handler=store.issue_refund,
            region_of=lambda a: store.customer_region(a["customer_id"]),
        ),
        ToolSpec(
            name="update_reservation",
            description="Change dates, party size or notes on an existing reservation.",
            effect=WRITE,
            input_schema=_schema(
                {
                    "reservation_id": RESERVATION_ID,
                    "check_in": DATE,
                    "check_out": DATE,
                    "guests": {"type": "integer", "minimum": 1, "maximum": 12},
                    "notes": {"type": "string", "maxLength": 500},
                },
                ["reservation_id"],
            ),
            handler=store.update_reservation,
            region_of=lambda a: store.reservation_region(a["reservation_id"]),
        ),
        ToolSpec(
            name="cancel_reservation",
            description="Cancel a reservation. Irreversible; always routed to a human approver.",
            effect=DESTRUCTIVE,
            input_schema=_schema(
                {
                    "reservation_id": RESERVATION_ID,
                    "reason": {"type": "string", "minLength": 3, "maxLength": 280},
                },
                ["reservation_id", "reason"],
            ),
            handler=store.cancel_reservation,
            region_of=lambda a: store.reservation_region(a["reservation_id"]),
        ),
        ToolSpec(
            name="export_customer_list",
            description="Export all guest profiles for a region. Bulk data cannot be recalled once it leaves, so this is treated as destructive.",
            effect=DESTRUCTIVE,
            input_schema=_schema({"region": REGION}, ["region"]),
            handler=store.export_customer_list,
            region_of=lambda a: a["region"],
        ),
    ]
    return {spec.name: spec for spec in specs}
