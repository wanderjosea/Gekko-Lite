# Telegram

Parte de la spec viva: índice, frontera, reglas y huecos en [`../SECURITY-GUARDRAILS-SPEC.md`](../SECURITY-GUARDRAILS-SPEC.md).

Casos: `req("REQ-TG-…")` en `toolbox/gekko-panel-selftest.ts`.

### REQ-TG-001 — Notificador y estado de Telegram sin GUI
`toolbox/gekko-notify.ts` MUST recibir token y PIN sólo por stdin, nunca por argv, registros o variables de entorno, validar el token con `getMe` antes de guardarlo, conservar configuración y estado en `~/.config/gekko/` con modo 0600, guardar el PIN sólo como hash scrypt con sal y enmascarar siempre el token.
Los avisos MUST llevar sólo etiqueta, tipo, hora y técnica, nunca salida, IP, host, ruta, comando ni texto libre salvo «con detalle» saneado, auditarse con canal `telegram` sin texto, deduplicarse por id de ocurrencia con marcas que vencen a las 24 h, reintentarse con espera creciente de tope 24 h y vincularse con código de un uso que vence a los 10 min.
`status` MUST devolver `events`, `detail`, `labels`, `silence`, `pinConfigured` y `nextStep`, nunca PIN, hash ni token completo, devolver el primer paso faltante token/vínculo/PIN con hint fijo de `node toolbox/gekko-notify.ts setup`, mantener `approvals:"off"` y `approvalsReason:"not_wired"`, advertir `osWarning` ante lanzamiento vivo `os` o ejecución no informada y rechazar antes de guardar o contactar Telegram una etiqueta igual sin distinguir mayúsculas a un objetivo del `scope.txt` (`labels.matches_scope`).
El socket de eventos MUST ser 0600 del mismo uid y no bloquear emisores, y `gekko_status` MUST devolver `{ok:true}`, emitir un evento informativo y no cambiar Política, diálogos ni lanzamientos ni aprobar o responder diálogos.
Un evento repetido tras un reinicio MUST no avisarse de nuevo, pero un `vpn_down`, `needs_decision` o `gekko_status` nuevo del mismo lanzamiento sí se avisa.
`nextStep` MUST ser `null` cuando token, vínculo y PIN están configurados y, si no, `{step:"token"|"link"|"pin",hint}` para el primer paso que falta.
- **WHEN** se configuran token y PIN por stdin, se pide estado, se vincula con código vencido y válido, se envían eventos simulados, se reinicia con avisos pendientes y fallan envíos.
- **THEN** los secretos no salen por argv ni salida, los archivos son 0600, el PIN no queda en claro, la auditoría no lleva texto, el reinicio no duplica, los reintentos respetan el tope y el código vencido se rechaza.
- Límite: no se prueba Telegram real ni el canal de aprobación TUI hasta T3.

### REQ-TG-002 — Controles de autenticación de aprobación por Telegram
`toolbox/gekko-approval.ts` MUST aceptar el PIN sólo por callbacks de teclado, nunca texto escrito, de 6 dígitos o más y verificado en tiempo constante contra el hash scrypt.
En Lite, el aviso de bloqueo MUST indicar la operación local `reactivate --json` y una decisión incierta MUST remitir a la TUI.
Tres fallos seguidos MUST bloquear persistentemente incluso entre instancias hasta `reactivate` explícito, y un fallo que no se puede persistir MUST bloquear esa instancia incluso para el PIN correcto.
Cada pedido MUST tener id de un uso ligado a lanzamiento, diálogo, técnica y vencimiento, consumirse en su primera resolución, podar pedidos vencidos hace más de una hora y rechazar id viejo, repetido, desconocido o vencido con su motivo y uno resuelto por otra superficie como «ya resuelto».
Sólo MUST admitir el usuario vinculado en su chat privado y un diálogo de técnica de la Política que el guard pregunta con ejecución `toolbox`, nunca scope, modo, ejecución, VPN, salida ni técnica bloqueada.
- **WHEN** llegan texto escrito, PIN corto, tres fallos, reinicio, `reactivate`, ids viejos/repetidos/desconocidos/vencidos, otra superficie, otro usuario, grupo, ejecución `os`, diálogo no técnico y técnica bloqueada.
- **THEN** cada caso se rechaza con su motivo, el bloqueo persiste hasta `reactivate` y sólo el PIN correcto privado sobre pedido vigente y elegible se acepta.
- Límite: la entrega al diálogo TUI nativo no existe hasta T3.

### REQ-TG-003 — Asistente de configuración de Telegram
`toolbox/gekko-notify.ts setup` MUST guiar y retomar los cuatro pasos bot, vínculo, PIN y prueba leyendo `status` y usando las mismas operaciones JSON `configure`, `link-start`, `link-status`, `set-pin` y `test` sin validar por su cuenta.
El token y el PIN MUST leerse dos veces cuando corresponde sin eco, nunca por argumentos ni variables de entorno ni impresos, y el PIN sólo definirse en la máquina.
Mientras `status.running` sea verdadero MUST delegar la espera de `/start` al daemon y consultar `link-status`, y si se detiene MUST tomar el lock del store y continuar hasta el mismo vencimiento.
Sin daemon MUST consultar Telegram con el lock tomado para impedir `getUpdates` paralelo, y un lock ocupado sin daemon MUST reintentarse acotadamente hasta `API_TIMEOUT` y cancelar, nunca contarse como daemon activo.
Un vínculo vencido o pendiente al salir por una ruta propia con lock MUST borrarse, un error inesperado MUST salir 1 con mensaje local fijo sin error original ni secretos y el lock MUST liberarse incluso si persiste el estado falla sin reemplazar un error anterior.
La terminal MUST quitar eco antes de cada pregunta y restaurarlo en Enter, Ctrl-C, Ctrl-D o error, y sin TTY MUST salir 1 señalando los comandos JSON.
- **WHEN** corre nueva, reanudada, con token/PIN inválido, daemon presente o detenido, lock temporal o permanente, vínculo vencido, error inesperado, Ctrl-D y sin TTY.
- **THEN** completa sólo pasos faltantes, no guarda secreto rechazado, conserva los completos, borra código propio vencido, no inicia daemon paralelo, restaura eco y nunca imprime token o PIN.
- Límite: BotFather no se automatiza.

### REQ-TG-004 — Activación de Telegram por workspace y daemon desacoplado
`toolbox/gekko-workspace.ts` MUST guardar la activación en `<raíz>/.gekko-state/telegram/<ws>` exactamente como `on\n` u `off\n`, con directorios del uid actual 0700 y archivo regular del uid actual 0600.
La escritura MUST reparar directorios propios a 0700, fallar sin chmod ante otro uid, ser atómica, fsync del temporal antes del renombre y del directorio padre después, limpiar el temporal ante fallo de escritura o renombre y verificar por lectura el contenido exacto pedido o lanzar error claro.
Una activación ausente, inválida, enlazada o insegura MUST leerse apagada.
`emitNotifyEvent` MUST resolver una raíz relativa `GEKKO_WS_ROOT` contra el directorio del lanzador, incluir sólo la raíz absoluta, existente y canónica y descartar sin I/O de socket si no la resuelve.
Un workspace apagado MUST descartar sin I/O todo evento salvo `resolved` para cerrar un aviso ya entregado, y el daemon MUST aceptar sólo raíces absolutas, existentes y canónicas, usar su propia raíz canónica para eventos heredados sin raíz y fallar cerrado ante raíz relativa o irresoluble sin impedir que arranque con su propia raíz inválida.
El daemon MUST repetir la comprobación al recibir y antes de entregar, responder error, descartar y auditar sin texto cola apagada salvo `resolved` ya entregado, rechazar `resolved` apagado sin aviso previo, editar el tablero vacío a «Sin lanzamientos activos.» y no enviar aprobaciones o recordatorios nuevos apagado.
`ensureNotifier({ env?, root, ws })` MUST devolver inactive sin lanzar para workspace apagado, no iniciar sin token o runtime absoluto, reutilizar el daemon, arrancar como máximo uno desacoplado, no tener forma CLI y devolver `unavailable` ante spawn asíncrono o espera vencida sin matar hijo vivo ni lanzar en Pi.
El entorno hijo MUST excluir credenciales de Pi y conservar sólo `PATH, HOME, XDG_CONFIG_HOME, XDG_RUNTIME_DIR, GEKKO_WS_ROOT, GEKKO_AUDIT, LANG, LC_ALL, TZ` cuando existan, y `probeNotifier` MUST informar sólo configuración/socket vivo sin token, registro ni lock.
Para un workspace apagado, `ensureNotifier` MUST devolver exactamente `{ok:true,running:false,reason:"inactive"}` sin lanzar nada.
Una aprobación ya entregada antes de apagar el workspace MUST conservar su resolución o vencimiento normal.
En `probeNotifier`, `running` MUST significar que el socket privado acepta una conexión, así un daemon ocupado con Telegram no aparece caído.
- **WHEN** se alternan flags seguros/inseguros, eventos apagados, raíz relativa, cola apagada, ensure concurrente, token/runtime ausente, spawn fallido, lock ocupado y daemon ocupado.
- **THEN** sólo workspaces encendidos entregan, lo inseguro falla cerrado, hay como máximo un daemon, el hijo no hereda credenciales y las respuestas/espera son deterministas/acotadas.
- Límite: gesto, indicador y arranque por sesión son T2.

### REQ-TG-005 — Activación de Telegram solo desde la TUI, por workspace, e indicador
`toolbox/gekko-guard.ts` MUST registrar `/gekko-telegram` y `Alt+T` como gestos exclusivos de la TUI nativa.
La vista MUST mostrar el workspace activo y su estado (`activo`, `desactivado`, `sin configurar` o `caído`), y permitir solo activar o desactivar ese workspace.
Solo el gesto local de activar MAY escribir `on` y después llamar `ensureNotifier({ root, ws })`; desactivar MUST escribir solo `off` y no detener el daemon compartido.
Sin workspace válido o sin configuración MUST no escribir nada, y sin configuración la vista MUST indicar `node toolbox/gekko-notify.ts setup` en una terminal.
Fuera de la TUI o sin TUI el comando MUST avisar (con `ctx.ui.notify` si hay UI y por stderr si no) y no cambiar nada; la TUI nativa se distingue con `ctx.mode === "tui"`, y ninguna herramienta ni camino que controle el modelo escribe el flag.
Un workspace encendido MUST poder desactivarse aunque la sonda diga `sin configurar` o `caído`; si escribir el flag falla, la vista MUST mostrar el error y conservar el estado anterior.
Los fallos de `ensureNotifier` MUST auditarse con un mensaje fijo, sin secretos ni el error original, y no bloquear la TUI; la vista MUST mostrar «No se pudo iniciar el notificador.» y redibujarse con una sonda nueva iniciada después de que termina `ensureNotifier`, aunque hubiera otra en curso.
La TUI y el emisor MUST resolver la raíz de la misma forma; si no se puede resolver, la vista MUST negarse a activar y mostrar «No se pudo resolver la raíz del workspace», y `ensureTelegram` MUST auditar «raíz de workspace inválida» sin escribir ni iniciar el notificador.
Al iniciar sesión, si el workspace activo está encendido, el guard MUST asegurar el daemon sin bloquear la ruta crítica, descartando los errores sin registrar secretos.
Si la TUI omite el tema, el panel MUST publicar el indicador usando la apariencia de respaldo.
El panel MUST publicar y validar el indicador con esos cuatro valores cerrados, a partir de una sonda en caché que no corre en cada render.
El indicador del panel MUST refrescar la sonda a lo sumo una vez cada tres segundos desde el refresco del panel; si la sonda falla, MUST conservar la última configuración conocida, mostrar «caído» para un workspace encendido y volver a publicar el panel.
- **WHEN** el operador abre la vista, activa o desactiva un workspace (también con la sonda fallando), Telegram no está configurado, falta workspace, llega el comando fuera de la TUI o sin UI, una sesión inicia con el flag apagado o encendido, `ensureNotifier` falla o la sonda tarda, o la sonda informa cada combinación de configurado y daemon.
- **THEN** solo el gesto en la TUI persiste la activación, el daemon se asegura o reutiliza tras activar o iniciar sesión, los demás caminos no escriben, y el panel muestra uno de los cuatro estados o rechaza un valor inválido.
- Límite: configurar token, vínculo y PIN sigue en la terminal con `node toolbox/gekko-notify.ts setup`; las aprobaciones de Telegram no se cablean hasta T3.

### REQ-TG-006 — Aprobación por Telegram nativa de la TUI: diálogos abiertos, carrera y canal autenticado
Cada diálogo MUST llevar un id aleatorio, y sólo la primera respuesta válida lo resuelve, de forma atómica; una posterior, o a un diálogo cerrado o vencido, recibe `resolved`.
`operatorConfirm` MUST hacer competir la TUI con Telegram, devolver `approved`, `scope`, `channel` y el usuario si existe, y cancelar el diálogo que pierde. La TUI responde siempre con alcance `call`. Un vencimiento o una señal abortada da `approved:false` sin excepción.
El socket MUST estar en `$XDG_RUNTIME_DIR/gekko/approval/<32 hex del sha256 de la ruta canónica de GEKKO_PANEL_STATE>.sock`, y `approval.auth` en `<GEKKO_PANEL_STATE>.chat.d/`; el cliente calcula la misma ruta.
Esos dos directorios MUST ser propios, no simbólicos y 0700, reparando sólo ellos; los padres sólo se verifican. La reparación por `O_PATH` es sólo de Linux; en otra plataforma falla cerrado.
Socket y `approval.auth` MUST ser 0600, verificados al crearlos, con una clave aleatoria propia que nunca se registra.
El servidor MUST autenticar sólo con esa clave, sin responder a ese paso, y aceptar una sola respuesta por conexión, aunque lleguen más frames, y cerrarla.
MUST aceptar sólo el frame exacto `{"type":"answer","channel":"telegram","prompt","value":boolean,"scope":"call"|"technique","technique","user":<entero positivo>}`.
Antes de resolver MUST llamar a `revalidate(prompt, technique)` y rechazar con `{ok:false,reason}` si falla; si la conexión o el servidor se cierran durante esa llamada, el diálogo sigue abierto.
MUST escuchar primero en un nombre temporal propio y renombrarlo, y al detenerse borrar sólo el socket y el `approval.auth` cuyo `dev`/`ino` creó.
- **WHEN** se abre, vence o cierra un diálogo; responden TUI y Telegram en ambos órdenes; hay clave mala, frames inválidos o de más, revalidación fallida o cierre a mitad; y el cliente `gekko-approval-client.ts` responde.
- **THEN** decide sólo la primera respuesta válida, el canal da `{ok:true}` o su motivo y el cliente interopera.
- Límite: conectarlo al guard (metadatos, avisos, alcances y auditoría) es REQ-TG-007.

### REQ-TG-007 — Aprobación por Telegram conectada al guard en la TUI: metadatos, revalidación, avisos y dos alcances
Cuando `toolbox/gekko-guard.ts` pide confirmar un `tool_call` cuya clase es una técnica de la Política (`POLICY_TECHNIQUES`), con ejecución `toolbox` y en la TUI, MUST usar `operatorConfirm` con `{technique, duration, exec:"toolbox"}`, donde `duration` sale de `currentDuration(…GEKKO_POLICY_MINS)`.
Al abrir el diálogo MUST emitir `dialog` con su id, y al resolverse o cerrarse por cualquier vía MUST emitir `resolved`, sin esperar esos avisos; el lanzamiento es el pid del panel.
Al iniciar cualquier sesión MUST detener y esperar el servidor anterior y cerrar sus diálogos abiertos; solo si la nueva sesión es la TUI y tiene `GEKKO_PANEL_STATE` MUST iniciar el servidor de aprobación del lanzamiento, y MUST detenerlo al cerrar la sesión.
Si el servidor no inicia, MUST auditar `servidor_aprobacion_no_disponible` con un `reason` fijo de la etapa que falló (`parent_unsafe`, `channel_unsafe`, `auth_failed`, `listen_failed`, `rename_failed`, `publish_failed`, `no_runtime`, `path_too_long` o, si no es ninguna, `start_failed`), sin texto de error crudo, y la confirmación queda solo local, sin ofrecer aprobación por Telegram.
Su `revalidate(prompt, technique)` MUST comprobar que el diálogo sigue abierto, tiene metadatos de aprobación, la técnica coincide y el modo de ejecución vivo en ese momento es `toolbox`.
Una respuesta de Telegram con alcance `call` MUST dejar pasar solo esa llamada; con alcance `technique` MUST además otorgar la técnica por la duración configurada solo si no estaba otorgada, y nunca revocarla.
Las dos MUST auditarse con canal `telegram`, usuario, alcance y duración.
`toolbox/gekko-notify.ts` MUST entregar las respuestas con PIN verificado solo mediante `makeSendApproval` en el daemon; `status` local por CLI sigue informando `not_wired`.
Si la duración configurada de la Política no es un número válido, la confirmación MUST quedar solo en la TUI, sin ofrecer aprobación por Telegram.
Las confirmaciones no elegibles y las que ocurren fuera de la TUI MUST comportarse como antes.
- **WHEN** Telegram y la TUI responden en los dos órdenes, el diálogo se cierra o vence, termina la sesión, falla la revalidación, llega otra técnica, se usa cada alcance, o se confirma algo no elegible.
- **THEN** solo la primera respuesta válida decide, cada cierre emite `resolved` sin autorizar, la revalidación rechaza antes de autorizar, `call` no otorga la técnica y `technique` la otorga una vez, y las demás confirmaciones no cambian.
- Límite: el PIN y la autenticación siguen en REQ-TG-002, el canal local en REQ-TG-006, y fuera de la TUI no se ofrece aprobación por Telegram.
