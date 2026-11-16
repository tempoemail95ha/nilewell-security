"""Find and load detection rules."""
from dataclasses import dataclass
from importlib import import_module
from importlib.util import find_spec
from types import ModuleType


@dataclass(frozen=True)
class RuleInfo:
    """The name and code location of a rule."""

    rule_id: str
    module: str
    title: str


RULES = {
    "SIGNIN-01": RuleInfo(
        "SIGNIN-01", "nwsec.rules.signin_01", "Many failed staff sign-ins from one address",
    ),
    "SIGNIN-02": RuleInfo(
        "SIGNIN-02", "nwsec.rules.signin_02", "Many failed sign-ins on one staff account",
    ),
    "SIGNIN-03": RuleInfo(
        "SIGNIN-03", "nwsec.rules.signin_03", "A sign-in that works from an address that failed on many accounts",
    ),
    "WEB-01": RuleInfo(
        "WEB-01", "nwsec.rules.web_01", "Many \"page not found\" answers from the shop to one address",
    ),
}


class UnknownRule(LookupError):
    """The rule has no entry."""


class PlannedRule(LookupError):
    """The rule has an entry and its code has yet to arrive."""


def info(rule_id: str) -> RuleInfo:
    """Get the entry for a rule."""
    try:
        return RULES[rule_id]
    except KeyError:
        raise UnknownRule(f"unknown rule: {rule_id}") from None


def load(rule_id: str) -> ModuleType:
    """Load the rule, preserving errors from an existing module."""
    module = info(rule_id).module
    try:
        return import_module(module)
    except ModuleNotFoundError as error:
        if error.name == module:
            raise PlannedRule(f"{rule_id} is planned and has no rule yet") from None
        raise


def status(rule_id: str) -> str:
    """Report whether the rule has code."""
    if find_spec(info(rule_id).module) is None:
        return "planned"
    load(rule_id)
    return "active"
