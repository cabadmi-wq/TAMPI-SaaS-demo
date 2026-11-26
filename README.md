# TAMPI SAAS 1.4 — Voice + WhatsApp + Google Calendar

Esta versión parte directamente de TAMPI-VOICE3-main y conserva el flujo Vapi + Google OAuth + PostgreSQL + Google Calendar.

## Qué se agregó

- WhatsApp Cloud API: verificación GET y webhook POST.
- Validación opcional de firma `X-Hub-Signature-256` mediante `WHATSAPP_APP_SECRET`.
- Envío de respuestas de texto por WhatsApp.
- Memoria de conversación por número de WhatsApp en PostgreSQL.
- Idempotencia para evitar procesar dos veces el mismo mensaje de Meta.
- IA de texto mediante Groq Chat Completions.
- Tool calling local para las mismas operaciones de calendario de TAMPI.
- `business_datetime`, disponibilidad, reserva, búsqueda, cancelación y reprogramación.
- Catálogo y preparación de pedidos existentes.
- Health con estado de WhatsApp y Groq.

## Variables nuevas en Render

Configura estas variables SIN subir secretos a GitHub:

- `WHATSAPP_VERIFY_TOKEN`: una cadena que tú inventes, por ejemplo una frase aleatoria larga.
- `WHATSAPP_ACCESS_TOKEN`: token de acceso de Meta.
- `WHATSAPP_PHONE_NUMBER_ID`: ID del número de WhatsApp Cloud API.
- `WHATSAPP_BUSINESS_ACCOUNT_ID`: ID de la cuenta de WhatsApp Business.
- `WHATSAPP_API_VERSION`: `v27.0` (ajústala si Meta muestra una versión posterior en tu panel).
- `WHATSAPP_APP_SECRET`: App Secret de Meta. Si se deja vacío, no se valida la firma; para producción se recomienda configurarlo.
- `GROQ_API_KEY`: clave de Groq.
- `GROQ_MODEL`: por defecto `openai/gpt-oss-120b`.

Mantén las variables que ya funcionan:
`DATABASE_URL`, `GOOGLE_CLIENT_ID`, `GOOGLE_CLIENT_SECRET`, `GOOGLE_REDIRECT_URI`, `TAMPI_ADMIN_TOKEN`, `TAMPI_MASTER_KEY`, `BUSINESS_ID`, `GOOGLE_CALENDAR_ID`, `TIMEZONE`.

## Webhook de Meta

Callback URL:

`https://tampi-voice.onrender.com/webhook/whatsapp`

Verify Token:

el mismo valor que pongas en `WHATSAPP_VERIFY_TOKEN`.

Suscribe el campo de mensajes de WhatsApp.

## Flujo

WhatsApp -> Meta -> `/webhook/whatsapp` -> Groq -> herramientas TAMPI -> Google Calendar -> Groq -> WhatsApp.

El número que llega en WhatsApp se usa como `customer_phone` para reservar, buscar, cancelar y reprogramar.

## Prueba rápida

1. Despliega esta versión.
2. Abre `/health`.
3. Verifica que:
   - `database_ok: true`
   - `calendar_connected: true`
   - `whatsapp_configured: true`
   - `groq_configured: true`
4. Configura el webhook en Meta.
5. Envía `Hola` desde el número de prueba.
6. Después prueba:
   - `Quiero una cita mañana a las 10`
   - confirma una reserva
   - consulta una cita
   - reprograma
   - cancela.

## Importante

La primera versión de SaaS usa `BUSINESS_ID` para enrutar el número de WhatsApp configurado. La base de datos ya guarda conversaciones por `business_id` y teléfono. Para ofrecer onboarding automático de muchos negocios, el siguiente paso es guardar `phone_number_id -> business_id` y conectar el onboarding de Meta para clientes.

Meta Cloud API usa el endpoint Graph:
`https://graph.facebook.com/<API_VERSION>/<WHATSAPP_PHONE_NUMBER_ID>/messages`

Groq usa:
`https://api.groq.com/openai/v1/chat/completions`

Nunca pongas tokens o secretos dentro de `app.py`, `render.yaml` o GitHub.
