import os
import smtplib
import ssl
from email.message import EmailMessage


def send_gmail(subject, message):
    sender = os.environ["GMAIL_ADDRESS"]
    password = os.environ["GMAIL_APP_PASSWORD"].replace(" ", "")
    recipient = os.environ["GMAIL_TO"]

    email = EmailMessage()
    email["From"] = sender
    email["To"] = recipient
    email["Subject"] = subject
    email.set_content(message)

    context = ssl.create_default_context()

    with smtplib.SMTP_SSL(
        "smtp.gmail.com",
        465,
        context=context,
        timeout=30
    ) as smtp:
        smtp.login(sender, password)
        smtp.send_message(email)


if __name__ == "__main__":
    send_gmail(
        "Global IT Alerts - Test",
        "Gmail bildirim sistemi basariyla calisiyor."
    )

    print("Gmail test mesaji gonderildi.")
