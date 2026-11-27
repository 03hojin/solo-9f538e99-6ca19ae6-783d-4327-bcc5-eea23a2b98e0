from __future__ import annotations

import os

from .control import create_app
from .dns_server import AuthoritativeUdpServer
from .host_state import HostState
from .state import AuthState


def main() -> None:
    http_host = os.environ.get("AUTH_HTTP_HOST", "0.0.0.0")
    http_port = int(os.environ.get("AUTH_HTTP_PORT", "8081"))
    dns_host = os.environ.get("DNS_BIND_HOST", "0.0.0.0")
    dns_port = int(os.environ.get("DNS_PORT", "5353"))

    state = AuthState()
    host_state = HostState(
        signer_provider=state.host_signing_key,
        clock_provider=state.drill_now,
    )
    host_state.ensure_view()
    udp = AuthoritativeUdpServer(state, dns_host, dns_port, host_state=host_state)
    actual_dns_port = udp.start()
    app = create_app(state, host_state=host_state)

    print(f"[auth] HTTP control on http://{http_host}:{http_port}")
    print(f"[auth] UDP DNS on {dns_host}:{actual_dns_port} (requested {dns_port})")
    print(f"[auth] persistent state: {state.path}")
    print(f"[auth] host-plane state: {host_state.path}")
    app.run(host=http_host, port=http_port, threaded=True, debug=False, use_reloader=False)


if __name__ == "__main__":
    main()
