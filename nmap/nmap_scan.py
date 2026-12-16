#!/usr/bin/env python3

import sys
import json
import subprocess
import xml.etree.ElementTree as ET
import ipaddress
import os
import tempfile
import fcntl
import re
import configparser
import logging
import time

from datetime import datetime, timezone
from logging.handlers import RotatingFileHandler


CONFIG_FILE = "/etc/zabbix-nmap/nmap_scan.conf"
OUTPUT_BASE = "/var/www/html/zabbix-nmap/"

LOG_FILE = "/var/log/nmap_scan.log"

logger = logging.getLogger("zabbix-nmap")


# ==========================================================
# LOGGING
# ==========================================================

def setup_logging():

    os.makedirs(
        os.path.dirname(LOG_FILE),
        exist_ok=True
    )

    logger.setLevel(logging.INFO)
    logger.propagate = False

    handler = RotatingFileHandler(
        LOG_FILE,
        maxBytes=10 * 1024 * 1024,
        backupCount=5,
        encoding="utf-8"
    )

    formatter = logging.Formatter(
        "%(asctime)s | %(levelname)s | %(message)s",
        datefmt="%Y-%m-%d %H:%M:%S"
    )

    handler.setFormatter(formatter)
    logger.addHandler(handler)


# ==========================================================
# GRAVAR JSON
# ==========================================================

def save_json(filename, data):

    directory = os.path.dirname(filename)

    os.makedirs(
        directory,
        exist_ok=True
    )

    fd, temp_path = tempfile.mkstemp(
        dir=directory,
        prefix=".nmap_",
        suffix=".tmp"
    )

    try:

        with os.fdopen(
            fd,
            "w",
            encoding="utf-8"
        ) as f:

            json.dump(
                data,
                f,
                indent=2
            )

            f.write("\n")
            f.flush()
            os.fsync(f.fileno())

        os.chmod(temp_path, 0o644)
        os.replace(temp_path, filename)

    finally:

        if os.path.exists(temp_path):
            os.unlink(temp_path)


# ==========================================================
# CARREGAR CONFIGURACAO
# ==========================================================

def load_config():

    config = configparser.ConfigParser(
        interpolation=None
    )

    if not config.read(CONFIG_FILE):
        raise FileNotFoundError(CONFIG_FILE)

    logger.info(
        "Configuracao carregada: %s",
        CONFIG_FILE
    )

    networks = config.get(
        "NETWORKS",
        "cidrs"
    ).replace(",", " ").split()

    tcp_ports = config.get(
        "PORTS",
        "tcp",
        fallback=""
    ).replace(",", " ").split()

    udp_ports = config.get(
        "PORTS",
        "udp",
        fallback=""
    ).replace(",", " ").split()

    timeout = config.getint(
        "SETTINGS",
        "timeout",
        fallback=1800
    )

    max_retries = config.getint(
        "SETTINGS",
        "max_retries",
        fallback=1
    )

    if not 1 <= timeout <= 86400:
        raise ValueError("Timeout invalido")

    if not 0 <= max_retries <= 10:
        raise ValueError("max_retries invalido")

    return (
        networks,
        tcp_ports,
        udp_ports,
        timeout,
        max_retries
    )


# ==========================================================
# VALIDAR REDES
# ==========================================================

def validate_networks(networks):

    network_list = []

    for network in networks:

        validated = ipaddress.ip_network(
            network,
            strict=False
        )

        if validated.version != 4:
            raise ValueError("Somente IPv4 suportado")

        network_list.append(str(validated))

    network_list = list(
        dict.fromkeys(network_list)
    )

    if not network_list:
        raise ValueError("Nenhuma rede configurada")

    return network_list


# ==========================================================
# VALIDAR PORTAS
# ==========================================================

def validate_ports(ports):

    port_set = set()

    for item in ports:

        for value in item.split(","):

            value = value.strip()

            if not value:
                continue

            if re.fullmatch(r"\d+", value):

                port = int(value)

                if not 1 <= port <= 65535:
                    raise ValueError(
                        f"Porta invalida: {port}"
                    )

                port_set.add(port)

            elif re.fullmatch(r"\d+-\d+", value):

                start, end = map(
                    int,
                    value.split("-")
                )

                if not 1 <= start <= end <= 65535:
                    raise ValueError(
                        f"Intervalo invalido: {value}"
                    )

                port_set.update(
                    range(start, end + 1)
                )

            else:

                raise ValueError(
                    f"Porta invalida: {value}"
                )

    if not port_set:
        return ""

    sorted_ports = sorted(port_set)

    ranges = []

    start = previous = sorted_ports[0]

    for port in sorted_ports[1:]:

        if port == previous + 1:
            previous = port

        else:

            ranges.append(
                str(start)
                if start == previous
                else f"{start}-{previous}"
            )

            start = previous = port

    ranges.append(
        str(start)
        if start == previous
        else f"{start}-{previous}"
    )

    return ",".join(ranges)


# ==========================================================
# EXECUTAR NMAP
# ==========================================================

def scan(networks, ports, protocol, timeout, max_retries):

    import selectors

    if not ports:
        return {}

    start_time = time.monotonic()
    last_update = start_time

    scan_type = "-sT" if protocol == "tcp" else "-sU"

    cmd = [
        "/usr/bin/nmap",
        scan_type,
        "-Pn",
        "-n",
        "--open",
        "-p", ports,
        "--max-retries", str(max_retries),
        "-oX", "-"
    ] + networks

    logger.info(
        "Iniciando scan %s | Redes: %s | Portas: %s",
        protocol.upper(),
        ",".join(networks),
        ports
    )

    hosts = {}

    parser = ET.XMLPullParser(events=("end",))

    process = subprocess.Popen(
        cmd,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        bufsize=0
    )

    selector = selectors.DefaultSelector()

    selector.register(
        process.stdout,
        selectors.EVENT_READ,
        data="stdout"
    )

    selector.register(
        process.stderr,
        selectors.EVENT_READ,
        data="stderr"
    )

    finished_success = False
    stderr_chunks = []
    stderr_size = 0

    try:

        while selector.get_map():

            now = time.monotonic()

            if now - start_time >= timeout:
                raise TimeoutError(
                    f"Timeout no scan {protocol}"
                )

            # Atualizar arquivos independentemente
            # da chegada de dados do Nmap
            if now - last_update >= 5:

                publish(
                    protocol,
                    hosts,
                    completed=False
                )

                last_update = now

                logger.info(
                    "Atualizacao parcial %s | Hosts: %d | Portas: %d",
                    protocol.upper(),
                    len(hosts),
                    sum(len(p) for p in hosts.values())
                )

            wait_time = min(
                1.0,
                max(0.0, timeout - (now - start_time)),
                max(0.0, 5 - (now - last_update))
            )

            events = selector.select(
                timeout=wait_time
            )

            for key, mask in events:

                stream = key.fileobj

                chunk = os.read(
                    stream.fileno(),
                    65536
                )

                if not chunk:

                    selector.unregister(stream)
                    stream.close()
                    continue

                if key.data == "stderr":

                    # Limitar armazenamento de erros
                    if stderr_size < 65536:
                        remaining = 65536 - stderr_size
                        stderr_chunks.append(
                            chunk[:remaining]
                        )
                        stderr_size += min(
                            len(chunk),
                            remaining
                        )

                    continue

                parser.feed(chunk)

                for event, element in parser.read_events():

                    if element.tag == "host":

                        address = element.find(
                            "address[@addrtype='ipv4']"
                        )

                        if address is None:
                            element.clear()
                            continue

                        ip = address.get("addr")

                        status = {}

                        for port in element.findall(
                            "./ports/port"
                        ):

                            if port.get("protocol") != protocol:
                                continue

                            number = port.get("portid")
                            state = port.find("state")

                            if state is None:
                                continue

                            port_state = state.get("state")

                            # Manter somente OPEN
                            if port_state == "open":
                                status[number] = "open"

                        if status:

                            hosts[ip] = dict(
                                sorted(
                                    status.items(),
                                    key=lambda x: int(x[0])
                                )
                            )

                            logger.info(
                                "%s | Host: %s | Portas abertas: %s",
                                protocol.upper(),
                                ip,
                                ",".join(status.keys())
                            )

                        element.clear()

                    elif element.tag == "finished":

                        if element.get("exit") == "success":
                            finished_success = True

        process.wait()

        if process.returncode != 0 or not finished_success:

            stderr_text = b"".join(
                stderr_chunks
            ).decode(
                "utf-8",
                errors="replace"
            ).strip()

            raise RuntimeError(
                f"Scan {protocol} nao concluido: "
                f"{stderr_text or process.returncode}"
            )

        parser.close()

        # Publicacao final
        publish(
            protocol,
            hosts,
            completed=True
        )

        elapsed = time.monotonic() - start_time

        logger.info(
            "Scan %s finalizado | Hosts: %d | Tempo: %.2fs",
            protocol.upper(),
            len(hosts),
            elapsed
        )

        return hosts

    except Exception:

        if process.poll() is None:
            process.kill()

        process.wait()

        logger.exception(
            "Erro durante scan %s",
            protocol.upper()
        )

        raise

    finally:
        selector.close()


# ==========================================================
# DISCOVERY LLD
# ==========================================================

def discovery(hosts, protocol):

    data = []

    for ip, ports in hosts.items():

        for port in ports:

            data.append({
                "{#IP}": ip,
                "{#PORT}": port,
                "{#PROTO}": protocol
            })

    return {"data": data}


# ==========================================================
# PUBLICAR JSON
# ==========================================================

def publish(protocol, hosts, completed=False):

    directory = os.path.join(
        OUTPUT_BASE,
        protocol
    )

    os.makedirs(
        directory,
        exist_ok=True
    )

    timestamp = datetime.now(
        timezone.utc
    ).isoformat()

    total_hosts = len(hosts)

    total_ports = sum(
        len(p) for p in hosts.values()
    )

    # Durante o scan, publicar arquivos parciais.
    # Ao concluir, atualizar os arquivos definitivos.
    suffix = "" if completed else ".partial"

    scan_file = os.path.join(
        directory,
        f"scan{suffix}.json"
    )

    discovery_file = os.path.join(
        directory,
        f"discovery{suffix}.json"
    )

    status_file = os.path.join(
        directory,
        "status.json"
    )

    save_json(
        scan_file,
        hosts
    )

    save_json(
        discovery_file,
        discovery(hosts, protocol)
    )

    # Preservar a data da ultima execucao concluida
    last_success = None

    if os.path.exists(status_file):

        try:
            with open(
                status_file,
                "r",
                encoding="utf-8"
            ) as f:

                previous = json.load(f)

                last_success = previous.get(
                    "last_success"
                )

        except (OSError, ValueError):
            logger.warning(
                "Nao foi possivel ler status anterior: %s",
                status_file
            )

    if completed:
        last_success = timestamp

    save_json(
        status_file,
        {
            "last_update": timestamp,
            "last_success": last_success,
            "protocol": protocol,
            "hosts": total_hosts,
            "ports": total_ports,
            "completed": completed,
            "status": "success" if completed else "running"
        }
    )

    logger.info(
        "JSON %s atualizado | Status: %s | Hosts: %d | Portas: %d",
        protocol.upper(),
        "COMPLETED" if completed else "RUNNING",
        total_hosts,
        total_ports
    )

    return {
        "status": "success" if completed else "running",
        "protocol": protocol,
        "hosts": total_hosts,
        "ports": total_ports,
        "timestamp": timestamp
    }


# ==========================================================
# MAIN
# ==========================================================

def main():

    start_total = time.monotonic()

    os.makedirs(
        OUTPUT_BASE,
        exist_ok=True
    )

    lock_path = os.path.join(
        OUTPUT_BASE,
        ".scan.lock"
    )

    with open(lock_path, "w") as lock:

        try:

            fcntl.flock(
                lock.fileno(),
                fcntl.LOCK_EX | fcntl.LOCK_NB
            )

        except BlockingIOError:

            logger.warning(
                "Scan ja esta em execucao"
            )

            raise RuntimeError(
                "Scan ja esta em execucao"
            )

        (
            networks,
            tcp_ports,
            udp_ports,
            timeout,
            max_retries
        ) = load_config()

        networks = validate_networks(networks)

        tcp_ports = validate_ports(tcp_ports)
        udp_ports = validate_ports(udp_ports)

        if not tcp_ports and not udp_ports:
            raise ValueError(
                "Nenhuma porta TCP ou UDP configurada"
            )

        logger.info("=" * 60)
        logger.info("Iniciando execucao Nmap")

        logger.info(
            "Redes configuradas: %s",
            ",".join(networks)
        )

        logger.info(
            "Portas TCP: %s",
            tcp_ports or "Desabilitado"
        )

        logger.info(
            "Portas UDP: %s",
            udp_ports or "Desabilitado"
        )

        results = []

        for protocol, ports in (
            ("tcp", tcp_ports),
            ("udp", udp_ports)
        ):

            if not ports:

                logger.info(
                    "Scan %s desabilitado",
                    protocol.upper()
                )

                continue

            try:

                hosts = scan(
                    networks,
                    ports,
                    protocol,
                    timeout,
                    max_retries
                )

                results.append({
                    "status": "success",
                    "protocol": protocol,
                    "hosts": len(hosts),
                    "ports": sum(len(p) for p in hosts.values())

                })

            except Exception as error:

                logger.exception(
                    "Falha no scan %s",
                    protocol.upper()
                )

                results.append({
                    "status": "error",
                    "protocol": protocol,
                    "error": str(error)
                })

        elapsed_total = time.monotonic() - start_total

        logger.info(
            "Execucao finalizada | Tempo total: %.2fs",
            elapsed_total
        )

        logger.info("=" * 60)

        print(json.dumps(results))

        if any(
            result["status"] == "error"
            for result in results
        ):
            return 1

        return 0


# ==========================================================
# EXECUCAO
# ==========================================================

if __name__ == "__main__":

    try:

        setup_logging()

        exit_code = main()

        sys.exit(exit_code)

    except Exception as error:

        if logger.handlers:

            logger.exception(
                "Erro geral na execucao"
            )

        else:

            print(
                str(error),
                file=sys.stderr
            )

        print(json.dumps({
            "status": "error",
            "error": str(error)
        }))

        sys.exit(1)
