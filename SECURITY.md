# Security policy

## Reporting a vulnerability

Please do not open a public issue. Use GitHub's private vulnerability reporting: on this repository's **Security** tab, choose **Report a vulnerability**.

Include what an attacker needs to start with, the steps to reproduce (a failing Go test is ideal), and what they gain. Use made-up credentials, never real ones.

Fixes are made on the latest version of the default branch. There is no guaranteed response time.

## Scope

Of most interest: anything that lets an agent obtain a secret's value, use a secret outside its grant, rules or bound hosts, bypass an approval, or alter the audit log unnoticed.

The README lists known limits under "What malware on a machine still gets", "Not built yet" and "What this does not protect against". A report that shows one of them is worse than described is welcome.

kvault has not had a professional security audit.
