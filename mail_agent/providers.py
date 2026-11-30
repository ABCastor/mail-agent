"""Provider selection at the credential boundary, with Microsoft delivery denied."""

from __future__ import annotations

from collections.abc import Collection
from typing import TYPE_CHECKING

from mail_agent.actions import SEND_ACTIONS, Action
from mail_agent.gmail import EndpointDenied
from mail_agent.repository import Account

if TYPE_CHECKING:
    from mail_agent.gmail import GmailAdapter, GmailAdapterFactory
    from mail_agent.graph import GraphAdapter, GraphAdapterFactory


MICROSOFT_UNAVAILABLE_ACTIONS = SEND_ACTIONS | frozenset(
    {Action.LIST_LABELS, Action.CREATE_LABEL, Action.RENAME_LABEL}
)


def provider_supports(provider: str, action: Action) -> bool:
    return provider != "microsoft" or action not in MICROSOFT_UNAVAILABLE_ACTIONS


class ProviderAdapterFactory:
    def __init__(
        self,
        gmail_factory: GmailAdapterFactory,
        graph_factory: GraphAdapterFactory,
    ) -> None:
        self.gmail_factory = gmail_factory
        self.graph_factory = graph_factory

    @property
    def _client_factory(self):
        """Compatibility with existing Gmail test/client injection points."""
        return self.gmail_factory._client_factory

    @_client_factory.setter
    def _client_factory(self, value):
        self.gmail_factory._client_factory = value

    @property
    def _access_token_resolver(self):
        return self.gmail_factory._access_token_resolver

    @_access_token_resolver.setter
    def _access_token_resolver(self, value):
        self.gmail_factory._access_token_resolver = value

    def create(
        self,
        account: Account,
        required_actions: Collection[Action],
        *,
        delivery_enabled: bool = True,
    ) -> GmailAdapter | GraphAdapter:
        actions = frozenset(required_actions)
        if account.provider == "gmail":
            return self.gmail_factory.create(
                account, actions, delivery_enabled=delivery_enabled
            )
        if account.provider == "microsoft":
            # Refuse unsupported requests before credentials are read.
            if actions & SEND_ACTIONS:
                raise EndpointDenied("Microsoft mailboxes cannot send mail")
            if unsupported := actions & (MICROSOFT_UNAVAILABLE_ACTIONS - SEND_ACTIONS):
                names = ", ".join(sorted(action.value for action in unsupported))
                raise EndpointDenied(
                    f"Microsoft mailboxes do not support these actions: {names}"
                )
            return self.graph_factory.create(
                account, actions, delivery_enabled=False
            )
        raise ValueError("unsupported provider")
