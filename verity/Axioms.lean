import PQSafe

/-! The axioms each result depends on. `check.sh` runs this file and fails on
anything but Lean's three standard axioms. -/

#print axioms PQSafe.execute_target
#print axioms PQSafe.execute_deadline
#print axioms PQSafe.rotateKey_deadline
#print axioms PQSafe.executeRecovery_deadline
#print axioms PQSafe.execute_configured
#print axioms PQSafe.rotateKey_configured
#print axioms PQSafe.executeRecovery_configured
#print axioms pqsafe.covered
