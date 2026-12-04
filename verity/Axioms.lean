import PQSafe

/-! The axioms each result depends on. `check.sh` runs this file and fails on
anything but Lean's three standard axioms. -/

#print axioms PQSafe.execute_deadline
#print axioms PQSafe.execute_configured
#print axioms PQSafe.execute_needs_approval
#print axioms PQSafe.isValidSignature_needs_approval
#print axioms PQSafe.isValidSignatureLegacy_needs_approval
#print axioms pqsafe.covered
#print axioms pqsigner.covered
