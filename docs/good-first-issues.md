# Good first issues

These are bounded contributions that do not require changing the security core:

1. Add another malformed PAX fixture and document which strict check rejects it.
2. Add extraction tests for a new platform filesystem behavior.
3. Improve API documentation with a small example that uses an existing public function.
4. Add a regression test for a real-world tar producer, as long as the fixture is generated in the test and contains no private data.
5. Review error messages for clarity without changing stable error codes.

Security model changes need a design discussion first and must remain fail closed by default.
