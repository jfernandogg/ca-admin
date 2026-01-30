# 🔐 Gestor de Identidad mTLS (Versión Corporativa)

Este proyecto es una solución integral basada en Python y Streamlit para la gestión de una **Entidad Certificadora (CA) Interna**. Su objetivo principal es facilitar la implementación de **mTLS (Mutual TLS)** para asegurar el acceso a servicios críticos (como Open WebUI, paneles de administración o APIs internas) mediante certificados digitales únicos por usuario.

## 🚀 Descripción para el Usuario Final

Esta herramienta permite a los administradores de seguridad emitir "llaves digitales" (certificados) para los empleados o colaboradores externos.

### ¿Cómo funciona?
1.  **Emisión**: El administrador completa un formulario con el nombre, correo y departamento del usuario.
2.  **Descarga**: Se genera un archivo con extensión `.p12` protegido por una contraseña.
3.  **Instalación**: El usuario final recibe el archivo e instala el certificado en su navegador (Chrome, Firefox, Safari) o sistema operativo haciendo doble clic.
4.  **Acceso Seguro**: Una vez instalado, el navegador presentará automáticamente este certificado al intentar entrar en las aplicaciones protegidas de la empresa. Si el certificado es válido y no ha sido revocado, el acceso es concedido.

### Características Principales
*   **Autoservicio de CA**: Inicialización de la infraestructura de llaves con un solo clic.
*   **Certificados Personalizados**: Incluye metadatos como departamento y correo para auditoría.
*   **Gestión de Revocación**: Si un empleado deja la empresa o pierde su equipo, su acceso puede ser invalidado inmediatamente generando una lista de revocación (CRL).

---

## 🏗️ Arquitectura del Proyecto

El sistema está diseñado bajo un modelo de **PKI (Public Key Infrastructure) Ligera**, optimizada para ser ejecutada en contenedores o servidores internos.

### Componentes Técnicos

1.  **Frontend (Streamlit)**:
    *   Interfaz reactiva que gestiona el estado de la CA y los flujos de emisión/revocación.
    *   Proporciona botones de descarga directa para los artefactos criptográficos.

2.  **Motor Criptográfico (Python Cryptography)**:
    *   **CA Raíz**: Genera llaves RSA de 4096 bits con algoritmos de firma SHA256.
    *   **Certificados de Cliente**: Genera llaves RSA de 2048 bits con extensiones de `clientAuth`.
    *   **Empaquetado PKCS#12**: Combina la llave privada del cliente, su certificado y la cadena de la CA en un solo archivo seguro.

3.  **Capa de Persistencia**:
    *   `ca_storage/`: Directorio seguro que almacena la llave privada de la CA (`.key`), el certificado público (`.crt`) y el registro de auditoría (`issued_certs.csv`).

4.  **Flujo de Validación (Integración con Nginx)**:
    *   El portal exporta el certificado de la CA y la lista de revocación (CRL).
    *   **Nginx** utiliza estos archivos para validar en el *handshake* TLS que el cliente posee una llave firmada por nuestra CA y que no está en la lista negra.

### Diagrama de Flujo Lógico
```text
[ Administrador ] -> [ Streamlit UI ] -> [ Cryptography Lib ]
                                          |
                                          +--> [ Genera .p12 para Usuario ]
                                          +--> [ Actualiza issued_certs.csv ]
                                          +--> [ Exporta .crt/.crl para Nginx ]
```

---

## 🛠️ Instalación y Uso

### Requisitos
*   Python 3.9+
*   Dependencias: `streamlit`, `cryptography`, `pandas`

### Configuración rápida
1. Instala las dependencias:
   ```bash
   pip install streamlit cryptography pandas
   ```
2. Ejecuta la aplicación:
   ```bash
   streamlit run app.py
   ```

### 🐳 Ejecución con Docker (Recomendado)
Si prefieres no instalar dependencias localmente, puedes usar Docker:

1. **Construir y levantar:**
   ```bash
   docker-compose up -d --build
   ```
2. **Acceder:**
   Abre tu navegador en `http://localhost:8501`.

> **Nota sobre persistencia:** El contenedor utiliza el volumen de Podman/Docker llamado `ca_storage`. Esto garantiza que tus llaves y certificados existentes se mantengan seguros y sean utilizados por la aplicación.

## 🛡️ Seguridad
*   **Llaves Privadas**: La llave de la CA se almacena sin cifrar en el disco por defecto en esta versión. Se recomienda que el volumen `ca_storage` esté en un sistema de archivos cifrado o protegido por permisos restringidos.
*   **Producción**: Para entornos de alta criticidad, considere integrar este flujo con un HSM (Hardware Security Module) o Vault.

---
*Hecho con ❤️ por la División de Ciberseguridad.*