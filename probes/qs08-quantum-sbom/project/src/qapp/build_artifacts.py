"""Writes the quantum artifacts of the probe, each one by the SDK that owns its format.

Run from the project folder with the project's venv:

    .venv/bin/python src/qapp/build_artifacts.py

Four SDKs from four different projects write nine files into artifacts/:

    Cirq (cirq-core)        OpenQASM 2.0 and 3.0 of a Bell circuit, and the same circuit compiled to the CZ gate set
    PennyLane               OpenQASM 2.0 of a two-qubit variational circuit, after running it on lightning.qubit
    Qiskit                  OpenQASM 3.0 of a GHZ circuit, and the circuit transpiled to a basis and a line of
                            qubits, written as OpenQASM 3.0 and as QPY
    PyQIR                   QIR of a Bell circuit, as LLVM text (.ll) and as LLVM bitcode (.bc)

Every output is deterministic: fixed angles, fixed seeds, no clock in any file.
"""

import io
import sys
from pathlib import Path

import cirq
import pennylane as qml
import pyqir
from qiskit import QuantumCircuit, qasm3, qpy, transpile

OUT = Path(__file__).resolve().parents[2] / "artifacts"


def write(rel, data):
    path = OUT / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    if isinstance(data, str):
        path.write_text(data, encoding="utf-8")
    else:
        path.write_bytes(data)
    print(f"{rel}  {path.stat().st_size} bytes")


def cirq_artifacts():
    q = cirq.LineQubit.range(2)
    bell = cirq.Circuit(cirq.H(q[0]), cirq.CNOT(q[0], q[1]), cirq.measure(*q, key="m"))
    write("openqasm2/bell_cirq.qasm", bell.to_qasm(version="2.0"))
    write("openqasm3/bell_cirq.qasm", bell.to_qasm(version="3.0"))
    compiled = cirq.optimize_for_target_gateset(bell, gateset=cirq.CZTargetGateset())
    write("compiled/bell_cirq_cz.qasm", compiled.to_qasm(version="2.0"))


def pennylane_artifacts():
    dev = qml.device("lightning.qubit", wires=2)

    @qml.qnode(dev)
    def ansatz(theta):
        qml.RY(theta, wires=0)
        qml.CNOT(wires=[0, 1])
        return qml.expval(qml.PauliZ(1))

    value = float(ansatz(0.5))
    print(f"lightning.qubit ran the ansatz: <Z1> = {value:.6f}")
    write("openqasm2/ry_cnot_pennylane.qasm", qml.to_openqasm(ansatz)(0.5))


def qiskit_artifacts():
    ghz = QuantumCircuit(3, 3, name="ghz")
    ghz.h(0)
    ghz.cx(0, 1)
    ghz.cx(1, 2)
    ghz.measure(range(3), range(3))
    write("openqasm3/ghz_qiskit.qasm", qasm3.dumps(ghz))
    target = transpile(
        ghz,
        basis_gates=["rz", "sx", "x", "cx"],
        coupling_map=[[0, 1], [1, 0], [1, 2], [2, 1]],
        optimization_level=1,
        seed_transpiler=42,
    )
    write("compiled/ghz_qiskit_transpiled.qasm", qasm3.dumps(target))
    buf = io.BytesIO()
    qpy.dump(target, buf)
    write("compiled/ghz_qiskit_transpiled.qpy", buf.getvalue())


def pyqir_artifacts():
    mod = pyqir.SimpleModule("bell", num_qubits=2, num_results=2)
    qis = pyqir.BasicQisBuilder(mod.builder)
    qis.h(mod.qubits[0])
    qis.cx(mod.qubits[0], mod.qubits[1])
    qis.mz(mod.qubits[0], mod.results[0])
    qis.mz(mod.qubits[1], mod.results[1])
    write("qir/bell_pyqir.ll", mod.ir())
    write("qir/bell_pyqir.bc", mod.bitcode())


if __name__ == "__main__":
    cirq_artifacts()
    pennylane_artifacts()
    qiskit_artifacts()
    pyqir_artifacts()
    sys.exit(0)
