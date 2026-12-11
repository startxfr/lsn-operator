"""SMTP sink and client of the mail e2e test, with the Python standard library only.

They run in the Messages backend image, which the test has already pulled: no image of
their own.

    python smtp.py sink 2525
        Accepts every message, AUTH PLAIN and LOGIN with any credentials, no STARTTLS,
        and prints one line per message: RECEIVED auth=<user> from=<sender> to=<rcpts>
        subject=<subject>.
    python smtp.py send <host> <port> <from> <to> <subject> <message-id>
        Sends one message, without TLS nor AUTH, as a mail server of the Internet does.
"""

import asyncio
import base64
import email
import smtplib
import sys
from email.message import EmailMessage


async def session(reader, writer):
    """Serve one SMTP session."""
    user, sender, rcpts = "", "", []

    async def reply(line):
        writer.write((line + "\r\n").encode())
        await writer.drain()

    async def read():
        return (await reader.readline()).decode(errors="replace").rstrip("\r\n")

    await reply("220 sink.e2e.test ESMTP")
    while True:
        line = await read()
        if not line and reader.at_eof():
            break
        verb = line.split(" ", 1)[0].upper()
        if verb in ("EHLO", "HELO"):
            writer.write(b"250-sink.e2e.test\r\n250-AUTH PLAIN LOGIN\r\n250 8BITMIME\r\n")
            await writer.drain()
        elif verb == "AUTH":
            parts = line.split()
            if parts[1].upper() == "PLAIN":
                token = parts[2] if len(parts) > 2 else ""
                if not token:
                    await reply("334 ")
                    token = await read()
                user = base64.b64decode(token).split(b"\0")[1].decode()
            else:
                await reply("334 VXNlcm5hbWU6")
                user = base64.b64decode(await read()).decode()
                await reply("334 UGFzc3dvcmQ6")
                await read()
            await reply("235 2.7.0 Authentication successful")
        elif verb == "MAIL":
            sender, rcpts = line.split(":", 1)[1].split()[0].strip("<>"), []
            await reply("250 OK")
        elif verb == "RCPT":
            rcpts.append(line.split(":", 1)[1].split()[0].strip("<>"))
            await reply("250 OK")
        elif verb == "DATA":
            await reply("354 End data with <CR><LF>.<CR><LF>")
            data = []
            while (chunk := await reader.readline()) not in (b".\r\n", b""):
                data.append(chunk[1:] if chunk.startswith(b"..") else chunk)
            msg = email.message_from_bytes(b"".join(data))
            print(f"RECEIVED auth={user} from={sender} to={','.join(rcpts)} subject={msg['Subject']}", flush=True)
            await reply("250 OK queued")
        elif verb == "QUIT":
            await reply("221 Bye")
            break
        else:
            await reply("250 OK")
    writer.close()


async def sink(port):
    server = await asyncio.start_server(session, "0.0.0.0", port)
    print(f"listening on {port}", flush=True)
    async with server:
        await server.serve_forever()


def send(host, port, sender, rcpt, subject, message_id):
    msg = EmailMessage()
    msg["From"], msg["To"], msg["Subject"], msg["Message-ID"] = sender, rcpt, subject, message_id
    msg.set_content("Inbound mail of the lsn-operator e2e test.")
    with smtplib.SMTP(host, int(port), local_hostname="client.e2e.test", timeout=30) as smtp:
        refused = smtp.send_message(msg)
    print("SENT", "refused=" + str(refused), flush=True)


if __name__ == "__main__":
    if sys.argv[1] == "sink":
        asyncio.run(sink(int(sys.argv[2])))
    else:
        send(*sys.argv[2:8])
