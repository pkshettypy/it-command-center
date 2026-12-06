from __future__ import annotations

from abc import ABC, abstractmethod
from typing import Any

from ..models import Account


class ConnectorError(RuntimeError):
    pass


class Connector(ABC):
    """A system Offboard Sweep can read accounts from and, optionally, act on.

    Every action must be reversible: `execute` returns undo data, and `undo`
    uses it to put things back. Nothing in the pilot deletes data.
    """

    name: str = "base"
    #: action type -> (human description, how undo works)
    actions: dict[str, tuple[str, str]] = {}
    #: estimated monthly cost of one paid seat, used for waste totals
    seat_cost: float = 0.0

    @abstractmethod
    def list_accounts(self) -> list[Account]: ...

    def can(self, action_type: str) -> bool:
        return action_type in self.actions

    def execute(self, action_type: str, account: Account) -> dict[str, Any]:
        raise ConnectorError(f"{self.name} does not support {action_type}")

    def undo(self, action_type: str, account_id: str, undo_data: dict[str, Any]) -> None:
        raise ConnectorError(f"{self.name} cannot undo {action_type}")
