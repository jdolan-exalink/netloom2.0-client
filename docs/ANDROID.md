# NetLoom para Android (prueba de concepto)

Esta es la primera versión de NetLoom para Android. Es una **prueba de concepto**: sirve
para ver que el cliente compila y se instala en un teléfono, no para usarla en producción.
Comparte la UI y el núcleo (`netloom-core`) con la versión de escritorio.

- Nombre: **NetLoom**, id de aplicación `ar.com.exalink.netloom`.
- Requiere **Android 7.0 (API 24)** o más nuevo y un teléfono **arm64** (casi todos los
  de los últimos años).

## Instalar el APK

El APK sale de la CI de GitHub, en cada PR y en cada push a `main`:

1. Entrá a **Actions**, abrí la corrida que te interese y bajá el artefacto
   `NetLoom-Android-apk-debug` (es un `.zip` con el `.apk` adentro).
2. Pasá el `.apk` al teléfono (cable, Drive, mail, lo que tengas a mano).
3. Abrilo desde el teléfono. Android te va a avisar que la app que usaste para abrirlo
   (Archivos, Chrome, Drive…) no tiene permiso para instalar apps: tocá **Configuración**
   y activá **Permitir de esta fuente** («orígenes desconocidos»). Volvé e instalá.
4. Play Protect puede advertir que no conoce la app. Elegí **Instalar de todos modos**.

Sobre la firma: el APK **no tiene firma de release**. Está firmado solo con la clave de
depuración que genera la CI en cada corrida (Android no instala APKs sin ninguna firma).
Por eso, para pasar de un APK a otro de **otra corrida**, primero desinstalá el anterior:
Android rechaza la actualización porque la clave cambió. La firma de verdad llega en otro PR.

## Primer uso

1. Cargá el nodo como en escritorio (servidor, usuario, contraseña, huella del certificado).
2. Tocá el botón de encendido. La primera vez Android muestra el aviso **«Solicitud de
   conexión»** de VPN: aceptalo. Si lo rechazás, la app muestra un error de permisos y
   lo vuelve a pedir en el próximo intento.
3. Con la VPN arriba, Android muestra el ícono de la llave en la barra de estado.

## Qué anda y qué no (todavía)

Anda (en teoría: ver «Qué se probó»):

- Login, descarga de la config, latido, revisiones y DNS: es el mismo núcleo que escritorio.
- El túnel WireGuard, con `VpnService` y el `GoBackend` de
  [wireguard-android](https://git.zx2c4.com/wireguard-android/) (wireguard-go, Apache 2.0).
- Tráfico y último handshake en la pantalla principal.

No anda todavía:

- **Mesh** (enlaces directos entre equipos): en Android todo el tráfico va por el hub. Si el
  servidor tiene mesh, la app lo indica con una nota en la conexión.
- **Contraseñas guardadas de forma segura**: por ahora van a un archivo privado de la app
  (`secrets.json`, solo lo lee NetLoom), **sin cifrar**. En un teléfono rooteado se pueden
  leer. El próximo PR las pasa a Android Keystore.
- **VPN siempre activa / reconexión con la app cerrada**: si Android mata la app, el túnel
  puede quedar sin nadie que lo vigile. Tampoco hay notificación permanente.
- **Iniciar con el sistema** y la bandeja: no existen en Android (el ajuste da error).
- Excluir apps del túnel, modo oscuro del sistema, tablets, x86: sin probar.

## Qué se probó

- **Sí**: que el APK compila en la CI (job «APK Android (sin firmar)») y que el núcleo
  pasa los tests de siempre, más los nuevos del backend de Android con un puente simulado.
- **No**: correrlo en un teléfono real. Nadie lo instaló todavía; el primer paso es
  probar conectar contra un servidor de prueba y reportar lo que falle (los logs están en
  **Ajustes → Registros**).

## Compilarlo en tu máquina

Necesitás:

- Rust (stable) con el target de Android: `rustup target add aarch64-linux-android`
- Node 20+
- JDK 17
- Android SDK y NDK (lo más simple: instalar Android Studio y, desde el SDK Manager,
  la NDK). Exportá las variables:

```bash
export JAVA_HOME=/ruta/al/jdk-17
export ANDROID_HOME=$HOME/Android/Sdk
export NDK_HOME=$ANDROID_HOME/ndk/<versión>
```

Después:

```bash
cd app
npm install
npx tauri android build --debug --apk --target aarch64
# APK: src-tauri/gen/android/app/build/outputs/apk/universal/debug/app-universal-debug.apk

# Con el teléfono conectado por USB (depuración USB activada):
npx tauri android dev
```

## Cómo está armado

```
app/src-tauri/
├── tauri.android.conf.json     id de la app, nombre y minSdk (solo Android)
├── gen/android/                Proyecto Android que generó `tauri android init` (se versiona)
└── plugins/netloom-vpn/        Plugin de Tauri para Android
    ├── android/…/VpnPlugin.kt  Kotlin: permiso de VPN, GoBackend (up / down / stats)
    └── src/android.rs          Rust: llama al Kotlin con `run_mobile_plugin`
crates/netloom-core/src/
├── tunnel/android.rs           `AndroidBackend`: el `TunnelBackend` de Android
└── secrets.rs                  `FileStore` (provisorio, solo Android)
```

El núcleo le pasa al plugin el mismo `.conf` estilo wg-quick que usa escritorio
(`TunnelConfig::to_conf()`); el plugin lo parsea con `com.wireguard.config.Config` y
levanta el túnel con `GoBackend`.

`gen/android` se versiona (como recomienda Tauri) porque tiene cambios propios: la
desugarización que pide wireguard-android, los íconos y la actividad principal. Si alguna
vez lo regenerás con `tauri android init`, revisá esos cambios con `git diff`.
