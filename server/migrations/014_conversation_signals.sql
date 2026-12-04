-- Short-lived WebRTC signaling. SDP/ICE is never retained as chat history.
CREATE TABLE IF NOT EXISTS conversation_signals (
  signal_id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  conversation_id UUID NOT NULL REFERENCES conversations(conversation_id) ON DELETE CASCADE,
  sender_public_id TEXT NOT NULL REFERENCES app_users(public_id) ON DELETE CASCADE,
  target_public_id TEXT NOT NULL REFERENCES app_users(public_id) ON DELETE CASCADE,
  payload JSONB NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  expires_at TIMESTAMPTZ NOT NULL DEFAULT (now() + interval '60 seconds'),
  consumed_at TIMESTAMPTZ,
  CHECK (sender_public_id <> target_public_id)
);
CREATE INDEX IF NOT EXISTS conversation_signals_target_idx
  ON conversation_signals(conversation_id,target_public_id,signal_id)
  WHERE consumed_at IS NULL;
CREATE INDEX IF NOT EXISTS conversation_signals_expiry_idx
  ON conversation_signals(expires_at);
