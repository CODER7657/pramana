"""HTTP surface over the kernel.

This module contains **no decision logic**. Every request is converted into a
:class:`~pramana.kernel.gate.PaymentRequest`, handed to ``Kernel.evaluate``, and
converted back. If a rule appears here that is not in the kernel, that is a bug:
the whole point of the facade is that the CLI, the benchmark and this API cannot
disagree about what is authorised.

Status codes fail closed
------------------------

    200  ALLOW
    403  REJECT   -- with the full verdict in the body
    400  malformed request, no decision reached
    401  no valid API key, nothing was read
    413  request too large, no decision reached
    429  too many requests from this client, nothing was read
    500  internal error, no decision reached
    503  not configured or a store did not answer, no decision reached

An integrator who checks only ``response.ok`` and ignores the body gets the
right answer. This is deliberate and it is the reason ``REJECT`` is not 200.

Returning 200-with-``decision: reject`` is arguably more RESTful -- the
evaluation *did* succeed, the payment merely was not authorised -- but it makes
the careless integration fail **open**, which is the one failure mode this
project exists to prevent. Correct REST semantics are not worth an unauthorised
payment. The ``decision`` field remains authoritative for anyone who reads it.

For the same reason, only 200 and 403 carry a ``decision`` field.
There is nothing in the others for a careless caller to misread as permission.

Who may ask
-----------

Every route that decides or changes something needs an API key, checked before the
body is read. A gate with no clients configured refuses everybody. ``/health`` and
``/v1/policy`` stay open.

``/v1/ap2/decide`` judges a signed AP2 payment itself. ``/v1/evaluate`` applies the
policy to results its caller reports, so the caller must have checked them.
"""

from __future__ import annotations

import logging
import uuid
from collections.abc import Awaitable, Callable
from pathlib import Path
from typing import Any, Final

from fastapi import APIRouter, Depends, FastAPI, Request, Response, status
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from fastapi.routing import APIRoute
from fastapi.security import HTTPBearer

from pramana import __version__
from pramana.adapters.ap2 import Presentation
from pramana.adapters.ap2_gate import Ap2Gate
from pramana.gateway.clients import ApiClient, ApiClients
from pramana.gateway.limits import RateLimit
from pramana.gateway.models import (
    Ap2CancelRequest,
    Ap2CancelResponse,
    Ap2DecideRequest,
    Ap2DecideResponse,
    ErrorResponse,
    EvaluateRequest,
    EvaluateResponse,
    HealthResponse,
)
from pramana.kernel.gate import GateResult, Kernel, PaymentRequest
from pramana.kernel.state import StateUnavailableError
from pramana.kernel.trace import TraceContext
from pramana.kernel.verify.rbi import PaymentFacts

logger = logging.getLogger(__name__)

TRACEPARENT_HEADER: Final = "traceparent"
ELAPSED_HEADER: Final = "x-pramana-elapsed-ms"
DECISION_HEADER: Final = "x-pramana-decision"
POLICY_HEADER: Final = "x-pramana-policy-version"
MAX_BODY_BYTES: Final = 262_144
DEFAULT_RATE: Final = 600


class _RefusedError(Exception):
    """No decision was reached, for a reason the caller may be told."""

    def __init__(
        self,
        status_code: int,
        error: str,
        detail: str,
        headers: dict[str, str] | None = None,
    ) -> None:
        super().__init__(error)
        self.status_code = status_code
        self.error = error
        self.detail = detail
        self.headers = headers


class LimitedRoute(APIRoute):
    """A route that will not read an endless body."""

    def get_route_handler(self) -> Callable[[Request], Awaitable[Response]]:  # type: ignore[override]
        handle = super().get_route_handler()

        async def _limited(request: Request) -> Response:
            await _read_limited(request)
            response: Response = await handle(request)
            return response

        return _limited


class _KeyedRoute(LimitedRoute):
    """A route that knows who is calling before it reads what they sent.

    A FastAPI dependency would run after the body was read and parsed, which lets a
    stranger make the server do work and learn how requests are validated.
    """

    def get_route_handler(self) -> Callable[[Request], Awaitable[Response]]:  # type: ignore[override]
        handle = super().get_route_handler()

        async def _keyed(request: Request) -> Response:
            sent = request.headers.getlist("authorization")
            clients: ApiClients = request.app.state.clients
            client = clients.authenticate(sent[0]) if len(sent) == 1 else None
            if client is None:
                raise _RefusedError(
                    status.HTTP_401_UNAUTHORIZED,
                    "unauthorized",
                    "A valid API key is required: Authorization: Bearer <key>.",
                    {"www-authenticate": "Bearer"},
                )
            wait = request.app.state.rate.wait_s(client.name)
            if wait:
                raise _RefusedError(
                    status.HTTP_429_TOO_MANY_REQUESTS,
                    "rate_limited",
                    "Too many requests. Nothing was read or decided.",
                    {"retry-after": str(wait)},
                )
            request.state.client = client
            response: Response = await handle(request)
            logger.info(
                "client=%s path=%s status=%s",
                client.name, self.path, response.status_code,
            )
            return response

        return _keyed


async def _read_limited(request: Request) -> None:
    """Read the body here, so a huge or endless one is dropped early."""
    body = bytearray()
    async for chunk in request.stream():
        body += chunk
        if len(body) > MAX_BODY_BYTES:
            raise _RefusedError(
                status.HTTP_413_CONTENT_TOO_LARGE,
                "too_large",
                f"The request is over {MAX_BODY_BYTES} bytes.",
            )
    # Starlette returns this from Request.body() instead of reading again.
    request._body = bytes(body)


def _decided(result: GateResult, payload: EvaluateResponse) -> JSONResponse:
    return JSONResponse(
        status_code=(
            status.HTTP_200_OK if result.is_allowed else status.HTTP_403_FORBIDDEN
        ),
        content=payload.model_dump(),
        headers={
            TRACEPARENT_HEADER: result.trace.traceparent(),
            DECISION_HEADER: payload.decision,
            POLICY_HEADER: payload.policy_version,
            ELAPSED_HEADER: f"{result.elapsed_ms:.3f}",
        },
    )


def _to_payment_request(
    body: EvaluateRequest, traceparent: str | None
) -> PaymentRequest:
    """Edge -> kernel. The only place wire types are unwrapped."""
    return PaymentRequest(
        mandate_ref=body.mandate_ref,
        facts=PaymentFacts(
            amount_paise=body.facts.amount_paise,
            currency=body.facts.currency,
            category=body.facts.category,
            afa_performed=body.facts.afa_performed,
            afa_at_registration=body.facts.afa_at_registration,
            pre_debit_notice_at=body.facts.pre_debit_notice_at,
            execution_at=body.facts.execution_at,
            mandate_valid_from=body.facts.mandate_valid_from,
            mandate_valid_until=body.facts.mandate_valid_until,
        ),
        protocol_results=tuple(o.to_obligation() for o in body.protocol_obligations),
        mandate_results=tuple(o.to_obligation() for o in body.mandate_obligations),
        merchant_results=tuple(o.to_obligation() for o in body.merchant_obligations),
        risk_context=body.risk_context,
        traceparent=traceparent,
    )


def evaluate_reported(
    kernel: Kernel,
    body: EvaluateRequest,
    traceparent: str | None,
    wire: type[EvaluateResponse] = EvaluateResponse,
) -> JSONResponse:
    """Apply the policy to results the caller reports."""
    result = kernel.evaluate(_to_payment_request(body, traceparent))
    return _decided(result, wire.from_result(result))


def create_app(
    kernel: Kernel,
    *,
    clients: ApiClients,
    ap2: Ap2Gate | None = None,
    rate_per_minute: int = DEFAULT_RATE,
) -> FastAPI:
    """Build the API around an already-constructed kernel.

    The kernel is injected rather than built here so that tests, the benchmark
    and a deployment all share one construction path. ``clients`` has no default, so
    nobody can open the gate by forgetting it. Without ``ap2`` the AP2 routes say
    they are not configured.
    """
    app = FastAPI(
        title="PRAMANA",
        version=__version__,
        description=(
            "Deterministic verification gate for agent-initiated payments. "
            "200 = allow, 403 = reject. A status-only integration fails closed."
        ),
    )
    app.state.kernel = kernel
    app.state.clients = clients
    app.state.ap2 = ap2
    app.state.rate = RateLimit(rate_per_minute)

    # -- middleware --------------------------------------------------------

    @app.middleware("http")
    async def _propagate_trace(
        request: Request, call_next: Callable[[Request], Awaitable[Response]]
    ) -> Response:
        """Echo the trace back so a caller can correlate without parsing a body."""
        response = await call_next(request)
        inbound = request.headers.get(TRACEPARENT_HEADER)
        if inbound and TRACEPARENT_HEADER not in response.headers:
            response.headers[TRACEPARENT_HEADER] = inbound
        return response

    # -- error handling ----------------------------------------------------

    @app.exception_handler(RequestValidationError)
    async def _on_validation_error(
        request: Request, exc: RequestValidationError
    ) -> JSONResponse:
        """A malformed request has no verdict, and says so."""
        problems = "; ".join(
            f"{'.'.join(str(p) for p in e.get('loc', ()))}: {e.get('msg', '')}"
            for e in exc.errors()[:5]
        )
        return JSONResponse(
            status_code=status.HTTP_400_BAD_REQUEST,
            content=ErrorResponse(
                error="invalid_request",
                detail=problems or "request failed validation",
                trace_id=_trace_of(request),
            ).model_dump(),
        )

    @app.exception_handler(_RefusedError)
    async def _on_refused(request: Request, exc: _RefusedError) -> JSONResponse:
        return JSONResponse(
            status_code=exc.status_code,
            content=ErrorResponse(
                error=exc.error, detail=exc.detail, trace_id=_trace_of(request)
            ).model_dump(),
            headers=exc.headers,
        )

    @app.exception_handler(Exception)
    async def _on_unexpected(request: Request, exc: Exception) -> JSONResponse:
        """Never leak internals, and never imply a decision was reached."""
        incident = uuid.uuid4().hex[:12]
        logger.exception("unhandled gateway error [incident=%s]", incident)
        return JSONResponse(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            content=ErrorResponse(
                error="internal_error",
                detail=(
                    f"The request could not be evaluated. No decision was "
                    f"reached. Incident {incident}."
                ),
                trace_id=_trace_of(request),
            ).model_dump(),
        )

    # -- routes ------------------------------------------------------------

    keyed = APIRouter(
        route_class=_KeyedRoute,
        # Checked by the route class. This only describes it in the API document.
        dependencies=[Depends(HTTPBearer(auto_error=False))],
        responses={
            400: {"model": ErrorResponse, "description": "Malformed request."},
            401: {"model": ErrorResponse, "description": "No valid API key."},
            413: {"model": ErrorResponse, "description": "Request too large."},
            429: {"model": ErrorResponse, "description": "Too many requests."},
        },
    )

    @keyed.post(
        "/v1/evaluate",
        response_model=EvaluateResponse,
        responses={
            200: {"description": "Authorised."},
            403: {"description": "Not authorised. The verdict is in the body."},
        },
        summary="Apply the policy to checks you ran yourself",
    )
    async def evaluate(body: EvaluateRequest, request: Request) -> Response:
        return evaluate_reported(
            request.app.state.kernel, body, request.headers.get(TRACEPARENT_HEADER)
        )

    # Plain functions, so waiting for the store does not stop other requests.

    @keyed.post(
        "/v1/ap2/decide",
        response_model=Ap2DecideResponse,
        responses={
            200: {"description": "Authorised, and the money is held."},
            403: {"description": "Not authorised. The verdict is in the body."},
            503: {"model": ErrorResponse, "description": "AP2 is not configured."},
        },
        summary="Decide one signed AP2 payment",
    )
    def decide(body: Ap2DecideRequest, request: Request) -> Response:
        client: ApiClient = request.state.client
        decision = _ap2(request).decide(
            Presentation(body.token, client.audience, body.nonce),
            facts=PaymentFacts(
                amount_paise=None, currency=None, **dict(body.facts)
            ),
            mandate_results=tuple(o.to_obligation() for o in body.mandate_obligations),
            merchant_results=tuple(
                o.to_obligation() for o in body.merchant_obligations
            ),
            risk_context=body.risk_context,
            traceparent=request.headers.get(TRACEPARENT_HEADER),
            reservation=body.reservation,
        )
        return _decided(decision.result, Ap2DecideResponse.from_decision(decision))

    @keyed.post(
        "/v1/ap2/cancel",
        response_model=Ap2CancelResponse,
        responses={
            503: {"model": ErrorResponse, "description": "The store did not answer."}
        },
        summary="Give held money back when an allowed payment was not made",
    )
    def cancel(body: Ap2CancelRequest, request: Request) -> Ap2CancelResponse:
        """Never call this for a payment that may have gone out."""
        try:
            client: ApiClient = request.state.client
            released = _ap2(request).release(body.reservation, client.audience)
        except StateUnavailableError as exc:
            raise _RefusedError(
                status.HTTP_503_SERVICE_UNAVAILABLE,
                "store_unavailable",
                "The hold could not be released. It is still in place.",
            ) from exc
        return Ap2CancelResponse(released=released)

    app.include_router(keyed)

    @app.get("/health", response_model=HealthResponse, summary="Liveness and config")
    async def health(request: Request) -> HealthResponse:
        k: Kernel = request.app.state.kernel
        return HealthResponse(
            status="ok",
            version=__version__,
            policy_version=k.policy.version,
            declared_obligations=len(k.policy.declared_ids),
            ledger_records=len(k.ledger) if k.ledger is not None else None,
            risk_adapters=[getattr(a, "name", "?") for a in k.risk_adapters],
        )

    @app.get("/v1/policy", summary="The policy in force")
    async def policy(request: Request) -> dict[str, Any]:
        """Exposed deliberately.

        A merchant subject to this gate is entitled to read the rules it is
        being held to, including the provision behind every regulatory one.
        A policy nobody can inspect is not a policy, it is a black box -- which
        is the thing we argue against.
        """
        k: Kernel = request.app.state.kernel
        return k.policy.to_dict()

    return app


def _ap2(request: Request) -> Ap2Gate:
    gate: Ap2Gate | None = request.app.state.ap2
    if gate is None:
        raise _RefusedError(
            status.HTTP_503_SERVICE_UNAVAILABLE,
            "not_configured",
            "This gate has no trusted AP2 issuers. No decision was reached.",
        )
    return gate


def _trace_of(request: Request) -> str | None:
    inbound = request.headers.get(TRACEPARENT_HEADER)
    if not inbound:
        return None
    parsed = TraceContext.parse(inbound)
    return parsed.trace_id if parsed else None


def default_app() -> FastAPI:
    """Zero-argument factory for ``uvicorn``.

        uvicorn pramana.gateway.app:default_app --factory

    ``create_app`` takes the kernel as a positional argument, deliberately, so
    tests and the benchmark share one construction path. The README told
    readers to point uvicorn at ``create_app`` directly, which raises
    ``TypeError`` -- and running the server is the second thing anyone tries
    after ``pramana demo``.

    Configuration comes from the environment so a deployment does not need to
    edit code:

    * ``PRAMANA_POLICY``  -- path to a policy YAML (default: the shipped one)
    * ``PRAMANA_LEDGER``  -- path to the JSONL ledger (default: ``var/ledger.jsonl``)
    * ``PRAMANA_CLIENTS`` -- path to the clients file, made with ``pramana keygen``.
      Without it every request that needs a key is refused
    * ``PRAMANA_ISSUERS`` -- path to the issuers you trust: a PEM file of root
      certificates, or a JSON Web Key Set. Without it the AP2 routes answer 503
    * ``PRAMANA_CRLS``    -- path to a PEM file of certificate revocation lists. Without
      it, revoked certificates are not noticed
    * ``PRAMANA_STATE``   -- path to the payment state (default: ``var/state.sqlite``),
      on a local disk that survives a restart. A ``postgresql://`` address instead lets
      gates on several machines share it
    * ``PRAMANA_RATE_PER_MINUTE`` -- requests one client may send (default: 600)

    A file that is named but cannot be used stops the server from starting.
    """
    import os  # noqa: PLC0415 -- only needed on the deployment path

    from pramana.adapters.ap2_trust import TrustedIssuers  # noqa: PLC0415
    from pramana.kernel.ledger.chain_log import (  # noqa: PLC0415
        EvidenceLedger,
        JsonlStore,
    )
    from pramana.kernel.state import PaymentState, SqliteState  # noqa: PLC0415
    from pramana.kernel.verify.policy import (  # noqa: PLC0415
        builtin_policy,
        load_policy,
    )

    policy_path = os.environ.get("PRAMANA_POLICY")
    policy = load_policy(Path(policy_path)) if policy_path else builtin_policy()
    ledger_path = os.environ.get("PRAMANA_LEDGER", "var/ledger.jsonl")
    kernel = Kernel(policy, ledger=EvidenceLedger(JsonlStore(ledger_path)))

    clients_path = os.environ.get("PRAMANA_CLIENTS")
    clients = ApiClients.load(clients_path) if clients_path else ApiClients()
    if not clients_path:
        logger.warning("PRAMANA_CLIENTS is not set: every keyed request is refused")
    issuers_path = os.environ.get("PRAMANA_ISSUERS")
    ap2 = None
    if issuers_path:
        crls = os.environ.get("PRAMANA_CRLS")
        trust = TrustedIssuers.load(
            Path(issuers_path), revocations=Path(crls) if crls else None
        )
        where = os.environ.get("PRAMANA_STATE") or "var/state.sqlite"
        state: PaymentState
        if where.startswith(("postgresql://", "postgres://")):
            from pramana.kernel.state_postgres import PostgresState  # noqa: PLC0415

            state = PostgresState(where)
        elif "://" in where or "=" in where:
            # SQLite would make a file of that name, and nothing would be shared.
            # Not echoed: it may hold a password.
            raise ValueError(
                "PRAMANA_STATE must be a file path without '=' or an address that "
                "starts with postgresql://"
            )
        else:
            state = SqliteState(where)
        ap2 = Ap2Gate(kernel, state=state, trust=trust)
    rate = int(os.environ.get("PRAMANA_RATE_PER_MINUTE") or DEFAULT_RATE)
    return create_app(kernel, clients=clients, ap2=ap2, rate_per_minute=rate)
