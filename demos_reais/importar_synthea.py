import csv
import sqlite3
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent
CSV_DIR = BASE_DIR
DB_PATH = BASE_DIR / "synthea_clinica.db"


def _encontrar_csv(nome: str) -> Path:
    direto = CSV_DIR / nome
    if direto.exists():
        return direto
    encontrados = list(CSV_DIR.rglob(nome))
    if not encontrados:
        raise FileNotFoundError(f"Arquivo '{nome}' não encontrado dentro de {CSV_DIR}")
    return encontrados[0]


def importar_para_sqlite(limite_pacientes: int = 30) -> None:
    patients_csv = _encontrar_csv("patients.csv")
    conditions_csv = _encontrar_csv("conditions.csv")
    medications_csv = _encontrar_csv("medications.csv")

    conn = sqlite3.connect(DB_PATH)
    cur = conn.cursor()

    cur.executescript(
        """
        DROP TABLE IF EXISTS medications;
        DROP TABLE IF EXISTS conditions;
        DROP TABLE IF EXISTS patients;

        CREATE TABLE patients (
            id TEXT PRIMARY KEY,
            first_name TEXT NOT NULL,
            last_name TEXT NOT NULL,
            ssn TEXT NOT NULL,
            birthdate TEXT NOT NULL,
            gender TEXT,
            city TEXT,
            state TEXT,
            healthcare_expenses REAL
        );

        CREATE TABLE conditions (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            patient_id TEXT NOT NULL,
            start_date TEXT,
            code TEXT,
            description TEXT NOT NULL,
            FOREIGN KEY (patient_id) REFERENCES patients(id)
        );

        CREATE TABLE medications (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            patient_id TEXT NOT NULL,
            start_date TEXT,
            code TEXT,
            description TEXT NOT NULL,
            reason_description TEXT,
            FOREIGN KEY (patient_id) REFERENCES patients(id)
        );
        """
    )

    ids_importados = set()
    with open(patients_csv, mode="r", encoding="utf-8") as f:
        for row in csv.DictReader(f):
            if len(ids_importados) >= limite_pacientes:
                break
            pid = row["Id"]
            ids_importados.add(pid)
            cur.execute(
                """
                INSERT INTO patients (id, first_name, last_name, ssn, birthdate, gender, city, state, healthcare_expenses)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    pid,
                    row["FIRST"],
                    row["LAST"],
                    row["SSN"],
                    row["BIRTHDATE"],
                    row.get("GENDER", ""),
                    row.get("CITY", ""),
                    row.get("STATE", ""),
                    float(row.get("HEALTHCARE_EXPENSES") or 0.0),
                ),
            )

    with open(conditions_csv, mode="r", encoding="utf-8") as f:
        for row in csv.DictReader(f):
            if row["PATIENT"] in ids_importados:
                cur.execute(
                    """
                    INSERT INTO conditions (patient_id, start_date, code, description)
                    VALUES (?, ?, ?, ?)
                    """,
                    (row["PATIENT"], row.get("START", ""), row.get("CODE", ""), row["DESCRIPTION"]),
                )

    with open(medications_csv, mode="r", encoding="utf-8") as f:
        for row in csv.DictReader(f):
            if row["PATIENT"] in ids_importados:
                cur.execute(
                    """
                    INSERT INTO medications (patient_id, start_date, code, description, reason_description)
                    VALUES (?, ?, ?, ?, ?)
                    """,
                    (
                        row["PATIENT"],
                        row.get("START", ""),
                        row.get("CODE", ""),
                        row["DESCRIPTION"],
                        row.get("REASONDESCRIPTION", ""),
                    ),
                )

    conn.commit()
    total_p = cur.execute("SELECT COUNT(*) FROM patients").fetchone()[0]
    total_c = cur.execute("SELECT COUNT(*) FROM conditions").fetchone()[0]
    total_m = cur.execute("SELECT COUNT(*) FROM medications").fetchone()[0]
    conn.close()

    print(f"Banco Synthea pronto em: {DB_PATH}")
    print(f"Importados: {total_p} pacientes | {total_c} diagnósticos | {total_m} prescrições")


if __name__ == "__main__":
    importar_para_sqlite(limite_pacientes=30)