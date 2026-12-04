export async function sendLegacyCallSignal(api, conversationId, targetPublicId, packet) {
  if (!api?.authenticated || typeof api.sendCallSignal !== "function" ||
      !packet || packet.type !== "call" || typeof packet.cid !== "string" ||
      !["offer", "answer", "ice", "end"].includes(packet.k)) {
    throw new TypeError("Некорректный сигнал старого звонка");
  }
  const { type, from, ts, ...signal } = packet;
  return api.sendCallSignal(conversationId, targetPublicId, signal);
}

export async function pollLegacyCallSignals(api, conversationId, {
  after = "0", onSignal
} = {}) {
  if (!api?.authenticated || typeof api.listCallSignals !== "function" ||
      typeof api.ackCallSignal !== "function" || typeof onSignal !== "function") {
    throw new TypeError("Нужны активная сессия, обработчик и API сигналов");
  }
  const batch = await api.listCallSignals(conversationId, { after });
  const signals = Array.isArray(batch?.signals) ? batch.signals : [];
  let acknowledged = 0;
  for (const signal of signals) {
    await onSignal({
      ...signal,
      type: "call",
      from: signal.fromId,
      ts: signal.ts
    });
    await api.ackCallSignal(conversationId, signal.signalId);
    acknowledged++;
  }
  return {
    nextCursor: String(batch?.nextCursor || after),
    received: signals.length,
    acknowledged
  };
}
