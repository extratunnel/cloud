// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 ExtraTunnel (Someet Shende, Shivansh Dwivedi)
// Playground samples. Every value here is made up; card numbers are standard test numbers.
export const SAMPLES = [
  { id: "discharge", name: "Hospital discharge note", preset: "hipaa", text:
`DISCHARGE SUMMARY - St. Mary's Medical Center
Patient: Maria Gonzalez    DOB: 03/14/1961    MRN: 00482211
Member ID: XGH 449 201 776    Attending: Dr. Samuel Okafor

Pt is a 64 y/o F admitted 11/28/2026 with community-acquired pneumonia (J18.9), hx of COPD and type 2 diabetes.
Treated with IV ceftriaxone, transitioned to oral antibiotics. SOB resolved, sats 96% on room air at discharge.

Follow-up with Dr. Okafor in 7 days. Daughter Ana Gonzalez (ana.gonzalez@mail.example, +1 (415) 555-0172) will drive her home
to 1450 Oak Street, Apt 3B, San Mateo, CA 94401.

Prompt: Rewrite this as a plain-language note the patient can understand, and list three warning signs to watch for.` },
  { id: "dispute", name: "Card dispute email", preset: "pci", text:
`From: Hannah Schmidt <hannah.schmidt@contoso.example>
To: disputes@acme-bank.example
Subject: Charge I did not make

Hello,

There is a charge of $1,284.00 on my Visa card 4111 1111 1111 1111 (exp 08/29, CVV 737) from "TECHSTORE ONLINE" on 2 December.
I did not make this purchase. Please refund it to my account DE89 3704 0044 0532 0130 00 (BIC COBADEFFXXX).

You can call me on +44 20 7946 0321 or write to Hauptstrasse 12, 10115 Berlin.

Thanks,
Hannah Schmidt

Prompt: Draft a reply that confirms we opened a dispute and explains the next steps.` },
  { id: "csv", name: "Customers CSV", preset: "gdpr", text:
`customer_id,full_name,email,phone,date_of_birth,iban,city,plan
CUS-10442,Jonas Becker,jonas.becker@mail.example,+44 7700 900123,1984-07-02,DE44 5001 0517 5407 3249 31,Hamburg,pro
CUS-10443,Priya Raman,priya.raman@acme.example,+44 20 7946 0958,1990-11-23,GB82 WEST 1234 5698 7654 32,London,team
CUS-10444,Lucas Moreau,l.moreau@mail.example,+33 6 39 98 12 34,1979-01-15,FR14 2004 1010 0505 0001 3M02 606,Lyon,pro
CUS-10445,Sofia Rossi,sofia.rossi@mail.example,+44 7700 900456,1995-05-30,IT60 X054 2811 1010 0000 0123 456,Milan,free

Prompt: Which plan has the most customers, and what would you email the free-plan customer?` },
  { id: "code", name: "Code with secrets", preset: "", text:
`# deploy.py - please help me find why the upload step times out
import os, boto3, stripe

AWS_ACCESS_KEY_ID = "AKIAIOSFODNN7EXAMPLE"
AWS_SECRET_ACCESS_KEY = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
stripe.api_key = "sk_live_51HqLyjWDarjtT1zdp7dcXAMPLEo0Qwerty12345"
DATABASE_URL = "postgres://app_admin:S3cure-Pa55@db.internal.acme.io:5432/billing"

def upload(path):
    s3 = boto3.client("s3", aws_access_key_id=AWS_ACCESS_KEY_ID, aws_secret_access_key=AWS_SECRET_ACCESS_KEY)
    s3.upload_file(path, "acme-invoices", os.path.basename(path))  # ops contact: dev.ops@acme.example` },
  { id: "hr", name: "HR letter", preset: "dpdp", text:
`Private and confidential

Dear Rohan Mehta,

Further to our meeting on 9 December, we confirm your revised salary of INR 34,50,000 per year from 1 January 2027.
Your PAN ABCPM1234F and Aadhaar 2345 6789 0124 are on file for payroll. Salary will be paid to account 50100234567812 (IFSC HDFC0001234),
and your UPI ID rohan.mehta@okhdfcbank stays linked for reimbursements.

Your manager, Kavya Iyer, will share the new objectives. Please call HR on +1 202 555 0143 with any questions.

Signed,
Neha Kapoor, People Team

Prompt: Turn this into a short, warm congratulations message for Slack.` },
];
