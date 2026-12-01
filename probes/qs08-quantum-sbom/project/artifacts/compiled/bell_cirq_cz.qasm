// Generated from Cirq v1.7.0

OPENQASM 2.0;
include "qelib1.inc";


// Qubits: [q(0), q(1)]
qreg q[2];
creg m_m[2];


u3(pi*0.5,0,0) q[0];
u3(pi*0.5,0,0) q[1];
cz q[0],q[1];
u3(pi*1,pi*2.0,0) q[0];
u3(pi*0.5,pi*1.0,0) q[1];

// Gate: cirq.MeasurementGate(2, cirq.MeasurementKey(name='m'), ())
measure q[0] -> m_m[0];
measure q[1] -> m_m[1];
