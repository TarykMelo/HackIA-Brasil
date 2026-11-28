# demos_reais/criar_banco_real.py
import sqlite3
from pathlib import Path

DB_PATH = Path(__file__).resolve().parent / "clinica_real.db"


def inicializar_banco() -> None:
    conn = sqlite3.connect(DB_PATH)
    cur = conn.cursor()

    cur.executescript(
        """
        DROP TABLE IF EXISTS prescricoes;
        DROP TABLE IF EXISTS pacientes;

        CREATE TABLE pacientes (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            nome TEXT NOT NULL,
            cpf TEXT UNIQUE NOT NULL,
            convenio TEXT NOT NULL,
            diagnostico_cid TEXT NOT NULL
        );

        CREATE TABLE prescricoes (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            paciente_id INTEGER NOT NULL,
            medicamento TEXT NOT NULL,
            dosagem TEXT NOT NULL,
            FOREIGN KEY (paciente_id) REFERENCES pacientes(id)
        );

        INSERT INTO pacientes (nome, cpf, convenio, diagnostico_cid) VALUES
            ('Maria Silva', '123.456.789-00', 'Unimed Nacional', 'E11 - Diabetes Mellitus Tipo 2'),
            ('Joao Carlos Pereira', '234.567.890-11', 'Bradesco Saude', 'F33 - Transtorno Depressivo Recorrente'),
            ('Ana Beatriz Costa', '345.678.901-22', 'SulAmerica', 'O14 - Pre-eclampsia Moderada'),
            ('Roberto Almeida Santos', '456.789.012-33', 'Amil One', 'I50 - Insuficiencia Cardiaca Congestiva'),
            ('Fernanda Lima Oliveira', '567.890.123-44', 'SUS', 'J45 - Asma Bronquica Persistente');

        INSERT INTO prescricoes (paciente_id, medicamento, dosagem) VALUES
            (1, 'Metformina', '850mg 2x/dia'),
            (2, 'Sertralina', '100mg 1x/dia'),
            (3, 'Metildopa', '250mg 3x/dia'),
            (4, 'Rivaroxabana', '20mg 1x/dia'),
            (5, 'Budesonida + Formoterol', '200/6mcg 12/12h');
        """
    )

    conn.commit()
    conn.close()
    print(f"Banco SQLite criado com sucesso em: {DB_PATH}")


if __name__ == "__main__":
    inicializar_banco()