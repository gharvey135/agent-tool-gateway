"""In-memory fakes for a hotel group's guest and booking systems.

These stand in for a CRM, a payments service and a reservation system. The
gateway only ever talks to them through the tool registry in tools.py.
"""

from __future__ import annotations

import copy
import itertools
from dataclasses import dataclass, field


class NotFound(Exception):
    pass


SEED_CUSTOMERS = {
    "C1001": {
        "customer_id": "C1001",
        "name": "Jane Doe",
        "region": "west",
        "email": "jane.doe@example.com",
        "phone": "+1 415 555 0134",
        "tier": "gold",
        "notes": "Prefers high floor. Card on file 4111 1111 1111 1111 for incidentals.",
    },
    "C1002": {
        "customer_id": "C1002",
        "name": "Omar Haddad",
        "region": "east",
        "email": "omar.h@example.org",
        "phone": "(212) 555-0188",
        "tier": "silver",
        "notes": "Late checkout requested on past stays.",
    },
    "C1003": {
        "customer_id": "C1003",
        "name": "Priya Nair",
        "region": "west",
        "email": "priya.nair@example.net",
        "phone": "+1 206 555 0199",
        "tier": "platinum",
        "notes": "Asked us to email jane dot doe at example dot com about the group booking.",
    },
    "C1004": {
        "customer_id": "C1004",
        "name": "Luis Ortega",
        "region": "west",
        "email": "l.ortega@example.com",
        "phone": "+1 503 555 0107",
        "tier": "standard",
        "notes": "",
    },
    "C1005": {
        "customer_id": "C1005",
        "name": "Mei Chen",
        "region": "west",
        "email": "mei.chen@example.com",
        "phone": "+1 619 555 0145",
        "tier": "gold",
        "notes": "",
    },
    "C1006": {
        "customer_id": "C1006",
        "name": "Sam Okafor",
        "region": "west",
        "email": "sam.okafor@example.com",
        "phone": "+1 702 555 0172",
        "tier": "standard",
        "notes": "",
    },
}

SEED_RESERVATIONS = {
    "R5001": {"reservation_id": "R5001", "customer_id": "C1001", "property": "SF-Union",
              "check_in": "2027-01-10", "check_out": "2027-01-13", "guests": 2,
              "status": "confirmed", "notes": ""},
    "R5002": {"reservation_id": "R5002", "customer_id": "C1002", "property": "NYC-Midtown",
              "check_in": "2027-02-01", "check_out": "2027-02-04", "guests": 1,
              "status": "confirmed", "notes": ""},
    "R5003": {"reservation_id": "R5003", "customer_id": "C1003", "property": "SEA-Pier",
              "check_in": "2027-03-05", "check_out": "2027-03-07", "guests": 3,
              "status": "confirmed", "notes": ""},
}


@dataclass
class Store:
    customers: dict = field(default_factory=lambda: copy.deepcopy(SEED_CUSTOMERS))
    reservations: dict = field(default_factory=lambda: copy.deepcopy(SEED_RESERVATIONS))
    refunds: list = field(default_factory=list)
    _refund_seq: itertools.count = field(default_factory=lambda: itertools.count(1))

    # --- lookups used by policy checks -------------------------------------------------
    def customer_region(self, customer_id: str) -> str | None:
        customer = self.customers.get(customer_id)
        return customer["region"] if customer else None

    def reservation_region(self, reservation_id: str) -> str | None:
        reservation = self.reservations.get(reservation_id)
        if not reservation:
            return None
        return self.customer_region(reservation["customer_id"])

    # --- tool implementations ----------------------------------------------------------
    def lookup_customer(self, customer_id: str) -> dict:
        if customer_id not in self.customers:
            raise NotFound(f"customer {customer_id} not found")
        return copy.deepcopy(self.customers[customer_id])

    def issue_refund(self, customer_id: str, amount: float, reason: str) -> dict:
        if customer_id not in self.customers:
            raise NotFound(f"customer {customer_id} not found")
        refund = {
            "refund_id": f"RF-{next(self._refund_seq):06d}",
            "customer_id": customer_id,
            "amount": round(float(amount), 2),
            "reason": reason,
            "status": "issued",
        }
        self.refunds.append(refund)
        return dict(refund)

    def update_reservation(self, reservation_id: str, **changes) -> dict:
        reservation = self.reservations.get(reservation_id)
        if not reservation:
            raise NotFound(f"reservation {reservation_id} not found")
        if reservation["status"] == "cancelled":
            raise NotFound(f"reservation {reservation_id} is cancelled")
        reservation.update({k: v for k, v in changes.items() if v is not None})
        return copy.deepcopy(reservation)

    def cancel_reservation(self, reservation_id: str, reason: str) -> dict:
        reservation = self.reservations.get(reservation_id)
        if not reservation:
            raise NotFound(f"reservation {reservation_id} not found")
        reservation["status"] = "cancelled"
        reservation["cancel_reason"] = reason
        return copy.deepcopy(reservation)

    def export_customer_list(self, region: str) -> dict:
        rows = [copy.deepcopy(c) for c in self.customers.values() if c["region"] == region]
        return {"region": region, "count": len(rows), "customers": rows}
