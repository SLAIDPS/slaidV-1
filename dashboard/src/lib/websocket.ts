import { WebSocketMessage } from "./types";
import { getToken } from "./auth";

const WS_URL = (typeof window !== "undefined")
  ? (process.env.NEXT_PUBLIC_WS_URL as string) || "wss://localhost:8443"
  : "wss://localhost:8443";

type MessageHandler = (msg: WebSocketMessage) => void;

class WebSocketClient {
  private ws: WebSocket | null = null;
  private handlers = new Map<string, MessageHandler[]>();
  private reconnectTimer: ReturnType<typeof setTimeout> | null = null;
  private _connected = false;

  get connected(): boolean {
    return this._connected;
  }

  connect(): void {
    const token = getToken();

    try {
      this.ws = new WebSocket(`${WS_URL}/api/v1/ws/dashboard`);

      this.ws.onopen = () => {
        this._connected = true;
        if (token) {
          this.ws?.send(JSON.stringify({ type: "auth", token }));
        }
      };

      this.ws.onmessage = (event: MessageEvent) => {
        try {
          const msg: WebSocketMessage = JSON.parse(event.data);
          const typeHandlers = this.handlers.get(msg.type);
          if (typeHandlers) {
            typeHandlers.forEach((handler) => handler(msg));
          }
        } catch {
          /* ignore */
        }
      };

      this.ws.onclose = () => {
        this._connected = false;
        this.reconnectTimer = setTimeout(() => this.connect(), 5000);
      };

      this.ws.onerror = () => {
        this.ws?.close();
      };
    } catch {
      this.reconnectTimer = setTimeout(() => this.connect(), 5000);
    }
  }

  disconnect(): void {
    if (this.reconnectTimer) clearTimeout(this.reconnectTimer);
    this.ws?.close();
    this._connected = false;
  }

  subscribe(type: string, handler: MessageHandler): () => void {
    const handlers = this.handlers.get(type) || [];
    handlers.push(handler);
    this.handlers.set(type, handlers);

    return () => {
      const current = this.handlers.get(type) || [];
      this.handlers.set(
        type,
        current.filter((h) => h !== handler)
      );
    };
  }
}

export const wsClient = new WebSocketClient();