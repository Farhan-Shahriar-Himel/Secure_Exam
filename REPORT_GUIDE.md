# SecureExam report guide (20–30 pages)

The assignment asks for a separate 20–30 page PDF report. Use this outline and insert screenshots from your own completed run; do not present placeholder screenshots or unexecuted results as real evidence.

1. **Title page** — SecureExam, course/lab, student details, submission date.
2. **Abstract** — problem, approach and results summary (about ½ page).
3. **Problem statement and objectives** — confidentiality, integrity, sender authentication and attacker evaluation.
4. **Background and theory** — AES, RSA, Fermat/primality context, Miller–Rabin, RSA-CRT, ElGamal signatures and SHA-256.
5. **System requirements** — three roles, functional requirements, constraints and allowed libraries.
6. **System architecture** — teacher-to-controller flow, database contents and private-key custody.
7. **Implementation** — key generation, upload/sign/encrypt pipeline, decrypt/verify pipeline, role-based screens.
8. **Security evaluation** — intercepted values, 48-bit test-key factorization, recovered p/q/d/AES key/paper, runtime, then 2048-bit timeout result and complexity estimate.
9. **Testing** — unit tests, end-to-end test cases, altered-ciphertext/hash/signature cases and screenshots.
10. **Limitations and future work** — textbook RSA is educational only; discuss OAEP, stronger signature standards, key recovery/rotation and deployment hardening.
11. **Conclusion** — summarize whether the objectives were met.
12. **References** — cite textbooks, official library documentation and course materials actually consulted.

Suggested screenshots: registration/private-key download (without exposing the private-key contents), teacher upload result, controller Verified result, a Tampered test if performed, attacker intercepted values, successful 48-bit recovery and the 2048-bit 60-second timeout.
