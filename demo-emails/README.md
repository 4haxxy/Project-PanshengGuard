# Demo email files

Synthetic `.eml` files for trying the **Upload the original email (.eml)** option on the scanner. They were generated for this project. No real person sent or received them, and the "attachments" are a few harmless bytes, not working programs.

| File | What PanshengGuard should find |
|---|---|
| `maybank-phishing-with-attachments.eml` | PHISHING. SPF, DKIM and DMARC all fail. Replies go to gmail.com. Attachments: `Invoice_Dec2026.pdf.exe` (double extension), `Form.docm` (macros), and `Statement.zip` containing `statement.pdf.scr`. A QR code in a picture leads to `m2u-verify.xyz`. A link imitates Maybank (`maybannk2u-secure.com`). |
| `poslaju-picture-only-qr.eml` | The text model sees only "Parcel on hold. See image." and scores it as legitimate. The file checks flag that the email is almost all picture and contains a DuitNow-style payment QR code, and the report warns above everything else. |
| `class-schedule-legitimate.eml` | LEGITIMATE. SPF, DKIM and DMARC pass, and the attached PDF raises no warnings. |

The second file is the point of the feature: the same scam as a picture gets past a text classifier, and only the whole file shows what it is.

To make your own: in Gmail, open an email, then **⋮ More** → **Download message**.
