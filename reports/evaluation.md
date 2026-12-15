# Vigil evaluation on synthetic data (seeds 2, 3, 4, 5, 6)

5 simulated months of a 150-person company: 51,916 auth events, 40,747 successful logins, 130 labelled attacks.
The thresholds were tuned on seed 1 only; these seeds were not looked at while tuning.

| Attack | Detected | Median minutes to detect |
|---|---|---|
| brute force | 20/20 | 1.5 |
| password spray | 15/15 | 5.3 |
| distributed brute force | 10/10 | 5.4 |
| credential stuffing | 15/15 | 2.9 |
| impossible travel | 15/15 | 0.0 |
| quiet takeover | 15/15 | 0.0 |
| lookalike takeover | 1/15 | 0.0 |
| user enumeration | 15/15 | 0.4 |
| slow brute force | 10/10 | 831.0 |

**Attacks detected: 116/130 (89%)**

Incidents raised: 239. Tied to a labelled attack: 188. Tied only to background scanning: 0. False alarms: 51 (12.5 per 10,000 logins, 0.34 a day).
Precision (incidents that point at real malicious activity): 78.7%.
Risk score AUC (attacker logins vs normal logins): 0.999.

False alarms by rule: impossible_travel 36, risky_login 9, success_after_failures 3, brute_force 3.
38 of the 51 false alarms involve a person's own privacy VPN, which exits in another country. Vigil flags the first hops and then learns the VPN as one of their usual places; listing known VPN providers in `trusted_asns` would remove most of the rest.

The risk score separates attacker logins from normal ones almost perfectly here because the simulated attackers use new countries, new networks and scripted user agents. The look-alike takeover row is the honest gap: an attacker on a residential connection in the victim's own city, with an ordinary browser, during working hours, only collects the new-network and new-device points and stays under the alert threshold.
Those logins still score 30 (median), above 99.7% of normal logins. A daily review list of every login scoring 30 or more would have held 0.8 normal logins a day and caught 15 of 15 look-alike takeovers: cheap enough for a person to skim, but it is a review queue, not an alert.

Examples of false alarms (these are the cases a human would still need to look at):

- success_after_failures: 'sai.gupta' logged in from 192.0.2.133 after 5 failed logins for the account and 5 from that IP in the last 30 minutes
- impossible_travel: 'priya.patel' logged in from Ahmedabad, IN and then Frankfurt, DE, 6,222 km apart, 102 minutes later (3,668 km/h)
- impossible_travel: 'meera.menon' logged in from Bengaluru, IN and then London, GB, 8,035 km apart, 27 minutes later (17,681 km/h)
- impossible_travel: 'yash.fernandes' logged in from Delhi, IN and then Amsterdam, NL, 6,357 km apart, 252 minutes later (1,513 km/h)
- impossible_travel: 'krishna.iyer' logged in from Singapore, SG and then Hyderabad, IN, 3,293 km apart, 202 minutes later (980 km/h)
- impossible_travel: 'yash.nair' logged in from Singapore, SG and then Bengaluru, IN, 3,164 km apart, 51 minutes later (3,690 km/h)
