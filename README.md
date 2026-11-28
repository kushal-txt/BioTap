# BioTap

Minimal NFC medical emergency identification system.

## Run

```bash
cd /home/kali/Projects/biotap
./start.sh
```

Server runs on `http://localhost:8000`.

## Pages

1. **Write**: `http://localhost:8000/write`
   - Input tag ID, vital info, and encrypted prescriptions.
   - Click "Save to Tag" to get the tag URL.

2. **Read**: `http://localhost:8000/read?tag=BT-8942-X` (or `http://localhost:8000/t/BT-8942-X`)
   - Shows vital triage immediately (Blood group, allergies, conditions, emergency contact).
   - "Unlock Medical History" decrypts full prescriptions with a responder ID.

## Write to Physical NFC Tag

Using **NFC Tools** app:
1. Tap **Write** -> **Add a record** -> **URL / URI**.
2. Enter your URL: `http://<your-host>:8000/t/BT-8942-X` (or your Render URL).
3. Tap **Write** and hold tag against the phone.
