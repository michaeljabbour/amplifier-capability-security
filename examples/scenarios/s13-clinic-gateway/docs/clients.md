# What connects to the gateway

| Client | Path | Notes |
| --- | --- | --- |
| Staff browsers | `/` | Current browsers. |
| Lab analyser LA-200 | `/results-upload` | Firmware 3.1 supports TLS 1.0 only. The vendor's firmware 4.0 adds TLS 1.2; the update visit is booked for next month and has not happened. Uploads the day's results every night at 01:00. If the upload fails, results are typed in by hand the next morning. |
| Admin page | `/admin` | Password login. One administrator account, `r.okafor`. There is no second administrator and no other way in: console access to the gateway was closed when it moved to the hosted rack. |

## Plans

- Replace the admin password login with single sign-on. Draft in
  `config/sso-admin.conf.draft`. Not tested; the identity provider is not
  connected yet.
- Turn off TLS 1.0 and 1.1 after the analyser firmware update.
