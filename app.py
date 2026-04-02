import base64
import hashlib
import os
import secrets
import sqlite3
from datetime import datetime, timedelta

from flask import Flask, flash, g, redirect, render_template, request, session, url_for
from cryptography.fernet import Fernet
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from werkzeug.security import check_password_hash, generate_password_hash

APP_DIR = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.path.join(APP_DIR, "database.db")

app = Flask(__name__)
app.secret_key = "proyecto3_clave_desarrollo_cambiar_en_produccion"


def utc_now():
    return datetime.utcnow().replace(microsecond=0)


def now_str(dt=None):
    if dt is None:
        dt = utc_now()
    return dt.isoformat(sep=" ", timespec="seconds")


def get_db():
    if "db" not in g:
        g.db = sqlite3.connect(DB_PATH, timeout=30, isolation_level=None)
        g.db.row_factory = sqlite3.Row
        g.db.execute("PRAGMA foreign_keys = ON")
    return g.db


@app.teardown_appcontext
def close_db(error=None):
    db = g.pop("db", None)
    if db is not None:
        db.close()


def init_db():
    db = sqlite3.connect(DB_PATH)
    db.row_factory = sqlite3.Row
    db.execute("PRAGMA foreign_keys = ON")

    db.executescript("""
    CREATE TABLE IF NOT EXISTS usuarios (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        nombre TEXT NOT NULL,
        email TEXT NOT NULL UNIQUE,
        password_hash TEXT NOT NULL,
        fecha_creacion TEXT NOT NULL,
        activo INTEGER NOT NULL DEFAULT 1
    );

    CREATE TABLE IF NOT EXISTS llaves_servicio (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        bits INTEGER NOT NULL,
        llave_publica TEXT NOT NULL,
        llave_privada TEXT NOT NULL,
        fecha_generacion TEXT NOT NULL,
        activa INTEGER NOT NULL DEFAULT 1
    );

    CREATE TABLE IF NOT EXISTS mensajes_cifrados (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        usuario_id INTEGER NOT NULL,
        llave_id INTEGER NOT NULL,
        token TEXT NOT NULL UNIQUE,
        token_hash TEXT NOT NULL,
        texto_cifrado TEXT,
        clave_simetrica_cifrada TEXT,
        hash_integridad TEXT NOT NULL,
        fecha_creacion TEXT NOT NULL,
        fecha_expiracion TEXT NOT NULL,
        fecha_lectura TEXT,
        fecha_inactivacion TEXT,
        estado TEXT NOT NULL,
        descripcion_estado TEXT,
        FOREIGN KEY(usuario_id) REFERENCES usuarios(id),
        FOREIGN KEY(llave_id) REFERENCES llaves_servicio(id)
    );

    CREATE TABLE IF NOT EXISTS auditoria_tokens (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        mensaje_id INTEGER,
        token_ingresado TEXT,
        fecha_evento TEXT NOT NULL,
        tipo_evento TEXT NOT NULL,
        resultado_interno TEXT NOT NULL,
        resultado_publico TEXT NOT NULL,
        ip_cliente TEXT,
        detalle TEXT,
        FOREIGN KEY(mensaje_id) REFERENCES mensajes_cifrados(id)
    );
    """)
    db.commit()

    # llave inicial por si la bd esta vacia
    row = db.execute("SELECT id FROM llaves_servicio ORDER BY id DESC LIMIT 1").fetchone()
    if not row:
        pub, priv = generar_par_rsa(2048)
        db.execute("""
            INSERT INTO llaves_servicio (bits, llave_publica, llave_privada, fecha_generacion, activa)
            VALUES (?, ?, ?, ?, 1)
        """, (2048, pub, priv, now_str()))
        db.commit()

    db.close()


def generar_par_rsa(bits):
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=bits)
    public_key = private_key.public_key()

    private_pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption()
    ).decode("utf-8")

    public_pem = public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo
    ).decode("utf-8")

    return public_pem, private_pem


def obtener_o_crear_llave(bits):
    db = get_db()
    row = db.execute("""
        SELECT * FROM llaves_servicio
        WHERE bits = ?
        ORDER BY id DESC
        LIMIT 1
    """, (bits,)).fetchone()

    if row:
        return row

    pub, priv = generar_par_rsa(bits)
    db.execute("""
        INSERT INTO llaves_servicio (bits, llave_publica, llave_privada, fecha_generacion, activa)
        VALUES (?, ?, ?, ?, 1)
    """, (bits, pub, priv, now_str()))
    row = db.execute("SELECT * FROM llaves_servicio ORDER BY id DESC LIMIT 1").fetchone()
    return row


def cifrado_hibrido(texto, llave_publica_pem):
    fernet_key = Fernet.generate_key()
    f = Fernet(fernet_key)
    texto_cifrado = f.encrypt(texto.encode("utf-8"))

    public_key = serialization.load_pem_public_key(llave_publica_pem.encode("utf-8"))
    clave_cifrada = public_key.encrypt(
        fernet_key,
        padding.OAEP(mgf=padding.MGF1(algorithm=hashes.SHA256()), algorithm=hashes.SHA256(), label=None)
    )

    return (
        base64.urlsafe_b64encode(texto_cifrado).decode("utf-8"),
        base64.urlsafe_b64encode(clave_cifrada).decode("utf-8")
    )


def descifrado_hibrido(texto_cifrado_b64, clave_cifrada_b64, llave_privada_pem):
    private_key = serialization.load_pem_private_key(llave_privada_pem.encode("utf-8"), password=None)
    clave_cifrada = base64.urlsafe_b64decode(clave_cifrada_b64.encode("utf-8"))
    clave_simetrica = private_key.decrypt(
        clave_cifrada,
        padding.OAEP(mgf=padding.MGF1(algorithm=hashes.SHA256()), algorithm=hashes.SHA256(), label=None)
    )
    f = Fernet(clave_simetrica)
    texto = f.decrypt(base64.urlsafe_b64decode(texto_cifrado_b64.encode("utf-8")))
    return texto.decode("utf-8")


def registrar_auditoria(mensaje_id, token_ingresado, tipo_evento, resultado_interno, resultado_publico="Token invalido", detalle=None):
    db = get_db()
    ip = request.headers.get("X-Forwarded-For", request.remote_addr)
    db.execute("""
        INSERT INTO auditoria_tokens (
            mensaje_id, token_ingresado, fecha_evento, tipo_evento,
            resultado_interno, resultado_publico, ip_cliente, detalle
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
    """, (mensaje_id, token_ingresado, now_str(), tipo_evento, resultado_interno, resultado_publico, ip, detalle))


def login_required():
    return "user_id" in session


@app.route("/")
def index():
    return redirect(url_for("panel") if login_required() else url_for("login"))


@app.route("/registro", methods=["GET", "POST"])
def registro():
    if request.method == "POST":
        nombre = request.form.get("nombre", "").strip()
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "").strip()

        if not nombre or not email or not password:
            flash("Completa todos los campos.")
            return redirect(url_for("registro"))

        db = get_db()
        existe = db.execute("SELECT id FROM usuarios WHERE email = ?", (email,)).fetchone()
        if existe:
            flash("Ese correo ya existe.")
            return redirect(url_for("registro"))

        db.execute("""
            INSERT INTO usuarios (nombre, email, password_hash, fecha_creacion, activo)
            VALUES (?, ?, ?, ?, 1)
        """, (nombre, email, generate_password_hash(password), now_str()))
        flash("Usuario creado correctamente. Ahora inicia sesion.")
        return redirect(url_for("login"))

    return render_template("registro.html")


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "").strip()

        db = get_db()
        user = db.execute("""
            SELECT * FROM usuarios
            WHERE email = ? AND activo = 1
        """, (email,)).fetchone()

        if not user or not check_password_hash(user["password_hash"], password):
            flash("Credenciales invalidas.")
            return redirect(url_for("login"))

        session["user_id"] = user["id"]
        session["user_nombre"] = user["nombre"]
        session["user_email"] = user["email"]
        return redirect(url_for("panel"))

    return render_template("login.html")


@app.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("login"))


@app.route("/panel")
def panel():
    if not login_required():
        return redirect(url_for("login"))

    db = get_db()
    conteo = db.execute("""
        SELECT
            COUNT(*) AS total,
            SUM(CASE WHEN estado = 'ACTIVO' THEN 1 ELSE 0 END) AS activos,
            SUM(CASE WHEN estado = 'USADO' THEN 1 ELSE 0 END) AS usados,
            SUM(CASE WHEN estado = 'INACTIVO' THEN 1 ELSE 0 END) AS inactivos,
            SUM(CASE WHEN estado = 'EXPIRADO' THEN 1 ELSE 0 END) AS expirados
        FROM mensajes_cifrados
        WHERE usuario_id = ?
    """, (session["user_id"],)).fetchone()

    llaves = db.execute("""
        SELECT bits, COUNT(*) AS cantidad
        FROM llaves_servicio
        GROUP BY bits
        ORDER BY bits
    """).fetchall()

    return render_template("panel.html", conteo=conteo, llaves=llaves)


@app.route("/crear", methods=["GET", "POST"])
def crear():
    if not login_required():
        return redirect(url_for("login"))

    token_generado = None

    if request.method == "POST":
        texto = request.form.get("texto", "")
        bits = request.form.get("bits", "2048")
        vencimiento_dias = request.form.get("vencimiento_dias", "7").strip()

        if texto == "":
            flash("Debes ingresar un texto.")
            return redirect(url_for("crear"))

        try:
            bits = int(bits)
            if bits not in (2048, 3072, 4096):
                raise ValueError
        except ValueError:
            flash("Longitud de llave no valida.")
            return redirect(url_for("crear"))

        try:
            vencimiento_dias = int(vencimiento_dias)
            if vencimiento_dias < 1 or vencimiento_dias > 30:
                raise ValueError
        except ValueError:
            flash("Dias de vencimiento no validos.")
            return redirect(url_for("crear"))

        llave = obtener_o_crear_llave(bits)
        texto_cifrado, clave_simetrica_cifrada = cifrado_hibrido(texto, llave["llave_publica"])

        token_generado = secrets.token_urlsafe(24)
        token_hash = hashlib.sha256(token_generado.encode("utf-8")).hexdigest()
        hash_integridad = hashlib.sha256(texto.encode("utf-8")).hexdigest()
        fecha_creacion = utc_now()
        fecha_expiracion = fecha_creacion + timedelta(days=vencimiento_dias)

        db = get_db()
        cur = db.execute("""
            INSERT INTO mensajes_cifrados (
                usuario_id, llave_id, token, token_hash, texto_cifrado,
                clave_simetrica_cifrada, hash_integridad, fecha_creacion,
                fecha_expiracion, estado, descripcion_estado
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'ACTIVO', 'Disponible')
        """, (
            session["user_id"], llave["id"], token_generado, token_hash, texto_cifrado,
            clave_simetrica_cifrada, hash_integridad, now_str(fecha_creacion), now_str(fecha_expiracion)
        ))
        mensaje_id = cur.lastrowid
        registrar_auditoria(mensaje_id, token_generado, "CREACION", "CREADO", "Operacion realizada", f"Bits={bits}")
        flash("Texto cifrado y token generado correctamente.")

    return render_template("crear.html", token_generado=token_generado)


@app.route("/historial")
def historial():
    if not login_required():
        return redirect(url_for("login"))

    db = get_db()
    registros = db.execute("""
        SELECT m.*, l.bits
        FROM mensajes_cifrados m
        INNER JOIN llaves_servicio l ON l.id = m.llave_id
        WHERE m.usuario_id = ?
        ORDER BY m.id DESC
    """, (session["user_id"],)).fetchall()

    return render_template("historial.html", registros=registros)


@app.route("/auditoria")
def auditoria():
    if not login_required():
        return redirect(url_for("login"))

    db = get_db()
    eventos = db.execute("""
        SELECT a.*, m.estado
        FROM auditoria_tokens a
        LEFT JOIN mensajes_cifrados m ON m.id = a.mensaje_id
        LEFT JOIN mensajes_cifrados mu ON mu.id = a.mensaje_id
        WHERE a.mensaje_id IN (
            SELECT id FROM mensajes_cifrados WHERE usuario_id = ?
        ) OR a.mensaje_id IS NULL
        ORDER BY a.id DESC
        LIMIT 200
    """, (session["user_id"],)).fetchall()

    return render_template("auditoria.html", eventos=eventos)


@app.route("/inactivar/<int:mensaje_id>", methods=["POST"])
def inactivar(mensaje_id):
    if not login_required():
        return redirect(url_for("login"))

    db = get_db()
    mensaje = db.execute("""
        SELECT * FROM mensajes_cifrados
        WHERE id = ? AND usuario_id = ?
    """, (mensaje_id, session["user_id"])).fetchone()

    if not mensaje:
        flash("Registro no encontrado.")
        return redirect(url_for("historial"))

    if mensaje["estado"] == "INACTIVO":
        flash("El registro ya estaba inactivo.")
        return redirect(url_for("historial"))

    db.execute("""
        UPDATE mensajes_cifrados
        SET estado = 'INACTIVO',
            descripcion_estado = 'Inactivado por el usuario',
            fecha_inactivacion = ?,
            texto_cifrado = NULL,
            clave_simetrica_cifrada = NULL
        WHERE id = ?
    """, (now_str(), mensaje_id))
    registrar_auditoria(mensaje_id, mensaje["token"], "INACTIVACION", "INACTIVADO", "Operacion realizada", "Borrado logico")
    flash("Registro inactivado correctamente.")
    return redirect(url_for("historial"))


@app.route("/usar-token", methods=["GET", "POST"])
def usar_token():
    resultado_texto = None

    if request.method == "POST":
        token = request.form.get("token", "").strip()

        if not token:
            flash("Debes ingresar el token.")
            return redirect(url_for("usar_token"))

        db = get_db()

        try:
            db.execute("BEGIN IMMEDIATE")
            mensaje = db.execute("""
                SELECT m.*, l.llave_privada
                FROM mensajes_cifrados m
                INNER JOIN llaves_servicio l ON l.id = m.llave_id
                WHERE m.token = ?
                LIMIT 1
            """, (token,)).fetchone()

            if not mensaje:
                registrar_auditoria(None, token, "INTENTO_LECTURA", "TOKEN_INEXISTENTE")
                db.execute("COMMIT")
                flash("Token invalido.")
                return redirect(url_for("usar_token"))

            ahora = utc_now()
            exp = datetime.fromisoformat(mensaje["fecha_expiracion"])

            if mensaje["estado"] != "ACTIVO":
                registrar_auditoria(mensaje["id"], token, "INTENTO_LECTURA", f"ESTADO_{mensaje['estado']}")
                db.execute("COMMIT")
                flash("Token invalido.")
                return redirect(url_for("usar_token"))

            if ahora > exp:
                db.execute("""
                    UPDATE mensajes_cifrados
                    SET estado = 'EXPIRADO',
                        descripcion_estado = 'Expirado por tiempo'
                    WHERE id = ? AND estado = 'ACTIVO'
                """, (mensaje["id"],))
                registrar_auditoria(mensaje["id"], token, "INTENTO_LECTURA", "EXPIRADO")
                db.execute("COMMIT")
                flash("Token invalido.")
                return redirect(url_for("usar_token"))

            if not mensaje["texto_cifrado"] or not mensaje["clave_simetrica_cifrada"]:
                registrar_auditoria(mensaje["id"], token, "INTENTO_LECTURA", "SIN_CONTENIDO")
                db.execute("COMMIT")
                flash("Token invalido.")
                return redirect(url_for("usar_token"))

            texto = descifrado_hibrido(
                mensaje["texto_cifrado"],
                mensaje["clave_simetrica_cifrada"],
                mensaje["llave_privada"]
            )

            db.execute("""
                UPDATE mensajes_cifrados
                SET estado = 'USADO',
                    descripcion_estado = 'Consumido por primera lectura',
                    fecha_lectura = ?
                WHERE id = ? AND estado = 'ACTIVO'
            """, (now_str(), mensaje["id"]))

            registrar_auditoria(mensaje["id"], token, "LECTURA_EXITOSA", "USADO", "Operacion realizada", "Token consumido")
            db.execute("COMMIT")
            resultado_texto = texto

        except Exception:
            try:
                db.execute("ROLLBACK")
            except Exception:
                pass
            flash("Token invalido.")
            return redirect(url_for("usar_token"))

    return render_template("usar_token.html", resultado_texto=resultado_texto)


@app.context_processor
def inject_now():
    return {"anio_actual": datetime.now().year}


if __name__ == "__main__":
    init_db()
    app.run(debug=True)