"use client";

import { useEffect, useRef, useCallback, useState } from "react";
import { WebSocketMessage } from "@/lib/types";
import { getToken } from "@/lib/auth";

type MessageHandler = (msg: WebSocketMessage) => void;

const WS_URL = (typeof window !== "undefined")
  ? (process.env.NEXT_PUBLIC_WS_URL as string) || "wss://localhost:8443"
  : "wss://localhost:8443";

export function useWebSocket() {
  const wsRef = useRef<WebSocket | null>(null);
  const handlersRef = useRef<Map<string, MessageHandler[]>>(new Map());
  const [connected, setConnected] = useState(false);
  const reconnectTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null);

  const connect = useCallback(() => {
    const token = getToken();

    try {
      const ws = new WebSocket(`${WS_URL}/api/v1/ws/dashboard`);
      wsRef.current = ws;

      ws.onopen = () => {
        setConnected(true);
        if (token) {
          ws.send(JSON.stringify({ type: "auth", token }));
        }
      };

      ws.onmessage = (event: MessageEvent) => {
        try {
          const msg: WebSocketMessage = JSON.parse(event.data);
          const typeHandlers = handlersRef.current.get(msg.type);
          if (typeHandlers) {
            typeHandlers.forEach((handler: MessageHandler) => handler(msg));
          }
        } catch {
          /* ignore parse errors */
        }
      };

      ws.onclose = () => {
        setConnected(false);
        reconnectTimerRef.current = setTimeout(connect, 5000);
      };

      ws.onerror = () => {
        ws.close();
      };
    } catch {
      reconnectTimerRef.current = setTimeout(connect, 5000);
    }
  }, []);

  const subscribe = useCallback((type: string, handler: MessageHandler) => {
    const handlers = handlersRef.current.get(type) || [];
    handlers.push(handler);
    handlersRef.current.set(type, handlers);

    return () => {
      const current: MessageHandler[] = handlersRef.current.get(type) || [];
      handlersRef.current.set(
        type,
        current.filter((h: MessageHandler) => h !== handler)
      );
    };
  }, []);

  useEffect(() => {
    connect();
    return () => {
      if (wsRef.current) wsRef.current.close();
      if (reconnectTimerRef.current) clearTimeout(reconnectTimerRef.current);
    };
  }, [connect]);

  return { connected, subscribe };
}