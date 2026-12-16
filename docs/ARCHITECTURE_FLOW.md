# Target message flow (future phase; not implemented)

```mermaid
sequenceDiagram
    participant A as Sender device
    participant S as Independent service
    participant B as Recipient device
    A->>S: Fetch recipient public prekey bundle
    S-->>A: Public identity/prekey material only
    A->>A: Verify identity state; establish E2EE session
    A->>A: Encrypt message locally
    A->>S: Opaque ciphertext envelope + routing token
    S->>S: Queue ciphertext with bounded TTL
    S-->>B: Generic push wake-up (no content)
    B->>S: Fetch queued ciphertext
    S-->>B: Opaque ciphertext envelope
    B->>B: Authenticate, decrypt and store locally
    B-->>S: Delivery acknowledgement
    S->>S: Delete ciphertext according to queue policy
```

The server must not receive plaintext, session secrets, ratchet secrets or attachment content keys. Message routing and timing may still create metadata and require separate minimisation work.
