import streamlit as st
import datetime
import os
import pandas as pd
from cryptography import x509
from cryptography.x509.oid import NameOID
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.serialization import pkcs12

# --- CONFIGURACIÓN DE RUTAS ---
STORAGE_DIR = "ca_storage"
CA_KEY_PATH = os.path.join(STORAGE_DIR, "mi_ca_interna.key")
CA_CERT_PATH = os.path.join(STORAGE_DIR, "mi_ca_interna.crt")
LOG_FILE_PATH = os.path.join(STORAGE_DIR, "issued_certs.csv")

if not os.path.exists(STORAGE_DIR):
    os.makedirs(STORAGE_DIR)

st.set_page_config(page_title="Gestor mTLS PRO - TuEmpresa", page_icon="🔐", layout="wide")

st.title("🔐 Gestor de Identidad mTLS (Versión Corporativa)")
st.markdown("""
Esta herramienta emite certificados digitales únicos para los empleados. 
Los atributos adicionales (Email/Cargo) permiten una auditoría granular en los logs de Nginx. 🏢
""")

# --- FUNCIONES NATIVAS DE CRIPTOGRAFÍA ---

def create_ca():
    """Genera una nueva CA Raíz con extensiones de seguridad estándar"""
    key = rsa.generate_private_key(public_exponent=65537, key_size=4096)
    
    subject = issuer = x509.Name([
        x509.NameAttribute(NameOID.COUNTRY_NAME, "CO"),
        x509.NameAttribute(NameOID.STATE_OR_PROVINCE_NAME, "Antioquia"),
        x509.NameAttribute(NameOID.LOCALITY_NAME, "Medellin"),
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, "TuEmpresa Seguridad Global"),
        x509.NameAttribute(NameOID.COMMON_NAME, "TuEmpresa Root CA v1"),
    ])
    
    # Construcción con extensiones profesionales
    builder = x509.CertificateBuilder()
    builder = builder.subject_name(subject)
    builder = builder.issuer_name(issuer)
    builder = builder.public_key(key.public_key())
    builder = builder.serial_number(x509.random_serial_number())
    builder = builder.not_valid_before(datetime.datetime.utcnow())
    builder = builder.not_valid_after(datetime.datetime.utcnow() + datetime.timedelta(days=3650))
    
    # Extensiones Críticas para una CA
    builder = builder.add_extension(
        x509.BasicConstraints(ca=True, path_length=None), critical=True,
    )
    builder = builder.add_extension(
        x509.KeyUsage(
            digital_signature=True,
            content_commitment=False,
            key_encipherment=False,
            data_encipherment=False,
            key_agreement=False,
            key_cert_sign=True,
            crl_sign=True,
            encipher_only=False,
            decipher_only=False,
        ), critical=True,
    )

    cert = builder.sign(key, hashes.SHA256())

    with open(CA_KEY_PATH, "wb") as f:
        f.write(key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.TraditionalOpenSSL,
            encryption_algorithm=serialization.NoEncryption(),
        ))
    
    with open(CA_CERT_PATH, "wb") as f:
        f.write(cert.public_bytes(serialization.Encoding.PEM))

def log_emission(serial, username, email, department):
    """Registra la emisión en el archivo CSV"""
    new_entry = {
        "serial": str(serial),
        "username": username,
        "email": email,
        "department": department,
        "issued_at": datetime.datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S"),
        "revoked_at": ""
    }
    if os.path.exists(LOG_FILE_PATH):
        df = pd.read_csv(LOG_FILE_PATH)
        df = pd.concat([df, pd.DataFrame([new_entry])], ignore_index=True)
    else:
        df = pd.DataFrame([new_entry])
    df.to_csv(LOG_FILE_PATH, index=False)

def generate_crl():
    """Genera una lista de revocación (CRL) basada en el CSV"""
    with open(CA_KEY_PATH, "rb") as f:
        ca_key = serialization.load_pem_private_key(f.read(), password=None)
    with open(CA_CERT_PATH, "rb") as f:
        ca_cert = x509.load_pem_x509_certificate(f.read())

    builder = x509.CertificateRevocationListBuilder()
    builder = builder.issuer_name(ca_cert.subject)
    builder = builder.last_update(datetime.datetime.utcnow())
    builder = builder.next_update(datetime.datetime.utcnow() + datetime.timedelta(days=7))

    if os.path.exists(LOG_FILE_PATH):
        df = pd.read_csv(LOG_FILE_PATH)
        revoked_serials = df[df["revoked_at"].notna() & (df["revoked_at"] != "")]["serial"]
        for s in revoked_serials:
            revoked_cert = x509.RevokedCertificateBuilder().serial_number(
                int(s)
            ).revocation_date(datetime.datetime.utcnow()).build()
            builder = builder.add_revoked_certificate(revoked_cert)

    crl = builder.sign(ca_key, hashes.SHA256())
    return crl.public_bytes(serialization.Encoding.PEM)

def generate_client_p12(username, email, department, p12_password):
    """Genera, firma y empaqueta un certificado de cliente con metadatos extendidos"""
    with open(CA_KEY_PATH, "rb") as f:
        ca_key = serialization.load_pem_private_key(f.read(), password=None)
    with open(CA_CERT_PATH, "rb") as f:
        ca_cert = x509.load_pem_x509_certificate(f.read())

    client_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    
    # Atributos extendidos del cliente
    subject = x509.Name([
        x509.NameAttribute(NameOID.COUNTRY_NAME, "CO"),
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, "TuEmpresa"),
        x509.NameAttribute(NameOID.ORGANIZATIONAL_UNIT_NAME, department),
        x509.NameAttribute(NameOID.COMMON_NAME, username),
        x509.NameAttribute(NameOID.EMAIL_ADDRESS, email),
    ])
    
    builder = x509.CertificateBuilder()
    builder = builder.subject_name(subject)
    builder = builder.issuer_name(ca_cert.subject)
    builder = builder.public_key(client_key.public_key())
    serial = x509.random_serial_number()
    builder = builder.serial_number(serial)
    builder = builder.not_valid_before(datetime.datetime.utcnow())
    builder = builder.not_valid_after(datetime.datetime.utcnow() + datetime.timedelta(days=365))
    
    # Extensiones para Certificado de Cliente
    builder = builder.add_extension(
        x509.KeyUsage(
            digital_signature=True,
            content_commitment=False,
            key_encipherment=True,
            data_encipherment=False,
            key_agreement=False,
            key_cert_sign=False,
            crl_sign=False,
            encipher_only=False,
            decipher_only=False,
        ), critical=True,
    )
    builder = builder.add_extension(
        x509.ExtendedKeyUsage([x509.oid.ExtendedKeyUsageOID.CLIENT_AUTH]),
        critical=False,
    )

    client_cert = builder.sign(ca_key, hashes.SHA256())

    p12_data = pkcs12.serialize_key_and_certificates(
        name=username.encode(),
        key=client_key,
        cert=client_cert,
        cas=[ca_cert],
        encryption_algorithm=serialization.BestAvailableEncryption(p12_password.encode())
    )
    return p12_data, serial

# --- INTERFAZ DE USUARIO ---

ca_exists = os.path.exists(CA_KEY_PATH)

with st.sidebar:
    st.header("⚙️ Infraestructura")
    if ca_exists:
        st.success("✅ CA Raíz Operativa")
        with open(CA_CERT_PATH, "rb") as f:
            st.download_button("📥 Descargar CA (para Nginx)", f, file_name="mi_ca_interna.crt")
        
        if st.button("🔄 Generar CRL Actualizada"):
            crl_data = generate_crl()
            st.download_button("🚫 Descargar CRL", crl_data, file_name="mi_ca_interna.crl")
            st.caption("Sube este archivo a Nginx para aplicar revocaciones.")
    else:
        st.error("⚠️ Sin CA activa")
        if st.button("🆕 Inicializar Nueva CA"):
            create_ca()
            st.rerun()

if ca_exists:
    tab1, tab2 = st.tabs(["🎟️ Emisión", "📋 Gestión y Revocación"])

    with tab1:
        col1, col2 = st.columns(2)
        with col1:
            st.subheader("Formulario de Emisión")
            with st.form("gen_form"):
                u_name = st.text_input("Nombre Completo / Usuario", placeholder="Juan Perez")
                u_email = st.text_input("Correo Corporativo", placeholder="jperez@tuempresa.com")
                u_dept = st.selectbox("Departamento / Cargo", ["IT", "RRHH", "Dirección", "Ventas", "Operaciones"])
                p_pass = st.text_input("Contraseña del archivo .p12", type="password")
                submit = st.form_submit_button("Generar Credencial")

        if submit:
            if all([u_name, u_email, p_pass]):
                with st.spinner("Generando identidad digital..."):
                    try:
                        p12_bytes, serial = generate_client_p12(u_name, u_email, u_dept, p_pass)
                        log_emission(serial, u_name, u_email, u_dept)
                        st.toast("Certificado generado con éxito", icon="🎉")
                        with col2:
                            st.subheader("📦 Paquete Listo")
                            st.info(f"El certificado para **{u_name}** está listo.")
                            st.download_button(
                                label=f"⬇️ Descargar {u_name}.p12",
                                data=p12_bytes,
                                file_name=f"{u_name.replace(' ', '_')}.p12",
                                mime="application/x-pkcs12"
                            )
                    except Exception as e:
                        st.error(f"Error técnico: {e}")
            else:
                st.warning("Completa todos los campos obligatorios.")

    with tab2:
        st.subheader("Historial de Certificados")
        if os.path.exists(LOG_FILE_PATH):
            df = pd.read_csv(LOG_FILE_PATH)
            st.dataframe(df, use_container_width=True)
            
            with st.expander("Revocar un certificado"):
                serial_to_revoke = st.text_input("Introduce el número de serie a revocar")
                if st.button("Confirmar Revocación"):
                    if serial_to_revoke in df['serial'].astype(str).values:
                        df.loc[df['serial'].astype(str) == serial_to_revoke, 'revoked_at'] = datetime.datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S")
                        df.to_csv(LOG_FILE_PATH, index=False)
                        st.success(f"Certificado {serial_to_revoke} revocado. ¡No olvides regenerar la CRL!")
                        st.rerun()
                    else:
                        st.error("Número de serie no encontrado.")
        else:
            st.info("Aún no se han emitido certificados.")
else:
    st.info("👋 Configura la CA en el panel lateral para empezar.")

st.divider()
st.caption("🛡️ Coassist Ltda Cybersecurity Division | mTLS Provisioning Portal")