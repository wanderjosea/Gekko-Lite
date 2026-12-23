"""Empaquetado F de la imagen final 066: montajes §4.4 y selección de entrada.

Sólo fixtures sintéticas: mountinfo fabricado, raíz de mentira y HOME falso. Cero Podman, cero contenedor,
cero red, cero imagen real, cero datos de campañas.
"""
import importlib.util
import io
import pathlib
import sys
import unittest
from types import SimpleNamespace
from unittest.mock import patch

AQUI = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(AQUI / "toolbox/pdf"))
import render  # noqa: E402

ESPEC = importlib.util.spec_from_file_location("check_diagnostic_oci", AQUI / "toolbox/pdf/check-diagnostic-oci.py")
oci = importlib.util.module_from_spec(ESPEC)
ESPEC.loader.exec_module(oci)

RAIZ_RO = "1 1 0:1 / / ro,relatime - overlay overlay rw,seclabel,relatime,lowerdir=/synthetic\n"
TMP = "2 1 0:2 / /tmp rw,noexec,nosuid,nodev,relatime - tmpfs tmpfs rw,size=33554432,inode64\n"
PROC = "3 1 0:3 / /proc rw,nosuid - proc proc rw\n"
ACEPTADA = RAIZ_RO + TMP + PROC
TAMANO = render.TMPFS_SIZE


def fixture(dirs, lineas, archivos=("etc/hosts", "etc/resolv.conf"), run_secrets=False, home="/tmp"):
    """Raíz y mountinfo sintéticos, en un directorio NUEVO para cada caso."""
    proc = dirs / "proc"
    (proc / "self").mkdir(parents=True, exist_ok=True)
    (proc / "self/mountinfo").write_text(lineas, encoding="ascii")
    raiz = dirs / "raiz"
    raiz.mkdir(parents=True, exist_ok=True)
    for nombre in archivos:
        (raiz / nombre).parent.mkdir(parents=True, exist_ok=True)
        (raiz / nombre).write_text("sintético\n", encoding="utf8")
    if run_secrets:
        (raiz / "run/secrets").mkdir(parents=True, exist_ok=True)
    return proc, raiz, home


class Montajes(unittest.TestCase):
    def setUp(self):
        import tempfile
        self.base = pathlib.Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.n = 0

    def raiz_de_prueba(self, lineas, archivos=("etc/hosts", "etc/resolv.conf"), run_secrets=False, home="/tmp"):
        self.n += 1
        proc, raiz, hog = fixture(self.base / str(self.n), lineas, archivos, run_secrets, home)
        return proc, raiz, hog

    def prueba(self, lineas, **kw):
        proc, raiz, hog = self.raiz_de_prueba(lineas, **kw)
        return render.mounts_attested(proc=proc, root=raiz, home=hog)

    def rechaza(self, lineas, msg=None, **kw):
        with self.assertRaises(ValueError, msg=msg):
            self.prueba(lineas, **kw)

    def test_acepta_la_configuracion_del_argv(self):
        self.assertEqual(self.prueba(ACEPTADA), {"mounts": 3, "tmpfs": "/tmp", "home": "/tmp"})
        self.assertEqual(self.prueba(ACEPTADA, home="/tmp/corrida")["home"], "/tmp/corrida")

    def test_raiz_de_lectura(self):
        self.rechaza(TMP + PROC)
        self.rechaza("1 1 0:1 / / rw,relatime - overlay overlay rw\n" + TMP + PROC)

    def test_tmp_opciones_y_tamano(self):
        self.rechaza(RAIZ_RO + "2 1 0:2 / /tmp rw - tmpfs tmpfs rw,exec,suid,dev,size=%d\n" % TAMANO + PROC)
        self.rechaza(RAIZ_RO + "2 1 0:2 / /tmp rw - tmpfs tmpfs rw,noexec,nosuid,nodev,size=%d\n" % (TAMANO + 1) + PROC)
        self.rechaza(RAIZ_RO + "2 1 0:2 / /tmp rw - ext4 /dev/synthetic rw,noexec,nosuid,nodev,size=%d\n" % TAMANO + PROC)
        self.rechaza(RAIZ_RO + PROC)

    def test_linux_mountinfo(self):
        actual = RAIZ_RO + PROC + (
            "2 1 0:2 / /tmp rw,nosuid,nodev,noexec,relatime - tmpfs tmpfs rw,size=32768k,inode64\n"
            "3 1 0:3 / /dev ro,nosuid - tmpfs tmpfs rw,size=65536k,mode=755\n"
        )
        self.assertEqual(self.prueba(actual)["tmpfs"], "/tmp")
        self.rechaza(actual.replace("nodev,", ""))
        self.rechaza(actual.replace("32768k", "32769k"))
        self.rechaza(actual + "4 1 0:4 / /opt/extra ro - btrfs /dev/synthetic ro\n")

    def test_runtime_metadata(self):
        # Podman synthesizes metadata under this run's own userdata directory.
        meta = f"3 1 0:3 /containers/overlay-containers/{'a'*64}/userdata/hostname /etc/hostname ro,nosuid,nodev,noexec - tmpfs tmpfs rw\n"
        guard = "4 1 0:4 /crun/.empty-directory /sys/devices/virtual/powercap ro - tmpfs tmpfs rw\n"
        valid = ACEPTADA + meta + guard + guard.replace("4 1 ", "5 4 ")
        self.prueba(valid)
        self.rechaza(valid.replace("hostname ro", "hostname rw"))
        self.rechaza(valid.replace("/userdata/", "/extraneous/"))
        self.rechaza(valid + meta.replace("a" * 64, "b" * 64).replace("hostname", "passwd"))
        self.rechaza(valid.replace("5 4 0:4", "5 4 0:8"))

    def test_sin_escritura_extra(self):
        for destino, extra in (("/run", "tmpfs tmpfs rw,mode=755"),
                               ("/var/tmp", "tmpfs tmpfs rw"),
                               ("/dev/shm", "tmpfs tmpfs rw"),
                               ("/dev", "tmpfs tmpfs rw,nosuid")):
            self.rechaza(ACEPTADA + "9 1 0:9 / %s rw - %s\n" % (destino, extra),
                         msg=f"montaje {destino}")

    def test_sin_contenido_del_host(self):
        self.rechaza(ACEPTADA + "8 1 0:8 / /run/secrets rw - tmpfs tmpfs rw\n")
        self.rechaza(ACEPTADA + "8 1 0:8 / /run/secrets/x ro - bind /dev/synthetic ro\n")
        self.rechaza(ACEPTADA, run_secrets=True)

    def test_archivos_de_la_imagen(self):
        self.rechaza(ACEPTADA + "7 1 0:7 / /etc/hosts rw - bind /dev/host ro\n")
        self.rechaza(ACEPTADA, archivos=("etc/resolv.conf",))
        _, raiz, hog = self.raiz_de_prueba(ACEPTADA, archivos=("etc/resolv.conf",))
        (raiz / "hosts.real").write_text("sintético\n", encoding="utf8")
        (raiz / "etc/hosts").symlink_to(raiz / "hosts.real")
        with self.assertRaises(ValueError):
            render.mounts_attested(proc=self.base / str(self.n) / "proc", root=raiz, home=hog)

    def test_home_en_tmp(self):
        self.rechaza(ACEPTADA, home="/home/gekko")
        self.rechaza(ACEPTADA, home="")
        self.rechaza(ACEPTADA, home="/tmp/../home")

    def test_destinos_duplicados(self):
        self.rechaza(ACEPTADA + TMP)

    def test_config_error_antes_de_stdin(self):
        html = io.BytesIO(b"<html>h</html>")
        salida = io.BytesIO()
        with patch.object(render, "mounts_attested", side_effect=ValueError("host mount under /run/secrets")), \
                patch.object(sys, "stdin", SimpleNamespace(buffer=html)), \
                patch.object(sys, "stdout", SimpleNamespace(buffer=salida)):
            self.assertEqual(render.guarded_input(lambda: 0), render.CONFIG_ERROR)
        self.assertEqual(html.tell(), 0)
        self.assertEqual(salida.getvalue(), b"")


class Empaquetado(unittest.TestCase):
    def setUp(self):
        self.docker = (AQUI / "toolbox/Dockerfile.pdf").read_text(encoding="utf8")

    def evidencia(self, entry, scripts):
        rutas = {nombre: {"type": "dir", "mode": "0o755", "uid": 0, "gid": 0}
                 for nombre in oci.TRACKED if nombre != "."}
        rutas["."] = {"type": "dir", "mode": "0o755", "uid": 0, "gid": 0}
        for nombre in scripts:
            rutas[nombre] = {"type": "file", "mode": "0o644", "uid": 0, "gid": 0}
        return {"user": "10001:10001", "entrypoint": oci.ENTRADAS[entry], "paths": rutas}

    def test_dockerfile_lleva_resources_y_la_entrada_render(self):
        self.assertIn("diagnostic.py render.py resources.py /usr/lib/gekko-pdf/", self.docker)
        self.assertIn('ENTRYPOINT ["/usr/bin/python3", "-IB", "/usr/lib/gekko-pdf/render.py"]', self.docker)
        self.assertIn("diagnostic.py", self.docker)  # el diagnóstico aprobado sigue empaquetado

    def test_la_entrada_diagnostica_conserva_su_contrato(self):
        oci.validate(self.evidencia("diagnostic", oci.SCRIPTS_DIAGNOSTICO), "diagnostic")
        with self.assertRaises(ValueError):
            oci.validate(self.evidencia("render", oci.SCRIPTS_RENDER), "diagnostic")

    def test_la_imagen_final_pide_render_y_resources(self):
        oci.validate(self.evidencia("render", oci.SCRIPTS_RENDER), "render")
        evidencia = self.evidencia("render", oci.SCRIPTS_DIAGNOSTICO)
        evidencia["paths"]["usr/lib/gekko-pdf/resources.py"] = None
        with self.assertRaises(ValueError):
            oci.validate(evidencia, "render")
        evidencia = self.evidencia("render", oci.SCRIPTS_RENDER)
        evidencia["entrypoint"] = oci.ENTRADAS["diagnostic"]
        with self.assertRaises(ValueError):
            oci.validate(evidencia, "render")


if __name__ == "__main__":
    unittest.main(verbosity=2)
