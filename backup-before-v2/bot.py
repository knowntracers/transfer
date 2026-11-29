#!/usr/bin/env python3
"""
KeyLock v4 - Full Auth System + Discord Bot
Register with key+HWID. Discord ID becomes permanent auth token.
Bot token and DB are pre-configured for this project.
"""

import discord
from discord.ext import commands, tasks
from discord import app_commands
import sqlite3
import re
import hashlib
import secrets
import string
import logging
import asyncio
import json
import os
import threading
import aiohttp
from datetime import datetime, timezone, timedelta
from typing import Optional
from http.server import BaseHTTPRequestHandler, HTTPServer
from socketserver import ThreadingMixIn
from urllib.parse import urlparse, parse_qs

# â"€â"€â"€ ENV / CONFIG â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€

def env(key: str, default=None):
    return os.environ.get(key, default)

def env_int(key: str, default: int = 0) -> int:
    val = os.environ.get(key, "").strip()
    try:
        return int(val) if val else default
    except ValueError:
        return default

# Project directory - DB lives here
_HERE = os.path.dirname(os.path.abspath(__file__))

CONFIG = {
    # â"€â"€ Bot credentials â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€
    "token": env(
        "DISCORD_TOKEN",
        "MTU3MzY4NzA1MDc4NjQ0NzQxMA.Ga6BAu.eNett-e7-IIm3f60v15HZsCMJiNqXmZAPUdXmQ",
    ),
    # Internal API key - loaders must send this header to use /auth and /event
    "internal_api_key": env("INTERNAL_API_KEY", ""),

    # â"€â"€ Discord IDs â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€
    "guild_id":           env_int("GUILD_ID"),
    "admin_role_id":      env_int("ADMIN_ROLE_ID"),
    "log_channel_id":     env_int("LOG_CHANNEL_ID"),
    "loader_log_channel_id": env_int("LOADER_LOG_CHANNEL_ID"),
    "verified_role_id":   env_int("VERIFIED_ROLE_ID"),
    "banned_role_id":     env_int("BANNED_ROLE_ID"),
    "fac_paid_role_id":   env_int("FAC_PAID_ROLE_ID"),
    "hwid_paid_role_id":  env_int("HWID_PAID_ROLE_ID"),

    # â"€â"€ Webhook URLs (set these in env or hard-code below) â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€
    # Admin/staff events: keygen, ban, unban, revoke, wipe
    "webhook_admin":  env("WEBHOOK_ADMIN",  ""),
    # Loader events:  login, failed auth, destruct, inject_fail, etc.
    "webhook_loader": env("WEBHOOK_LOADER", ""),

    # â"€â"€ Database â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€
    "db_path":      env("DB_PATH", os.path.join(_HERE, "keylock.db")),
    "mysql_host":   env("DB_HOST", ""),
    "mysql_port":   env_int("DB_PORT", 3306),
    "mysql_user":   env("DB_USER", ""),
    "mysql_pass":   env("DB_PASS", ""),
    "mysql_db":     env("DB_NAME", ""),

    # â"€â"€ Settings â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€
    "max_hwid_resets": env_int("MAX_HWID_RESETS", 1),
    "key_prefix":      env("KEY_PREFIX", "KL"),
    "api_port":        env_int("PORT", 8080),
}

# â"€â"€â"€ LOGGING â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    handlers=[
        logging.FileHandler(os.path.join(_HERE, "keylock.log")),
        logging.StreamHandler(),
    ],
)
log = logging.getLogger("KeyLock")

# â"€â"€â"€ DATABASE â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€

try:
    import pymysql
    import pymysql.cursors
    _PYMYSQL_OK = True
except ImportError:
    _PYMYSQL_OK = False


class _MysqlRow(dict):
    """Dict row that also supports integer indexing so row[0] works like sqlite3."""
    def __getitem__(self, key):
        if isinstance(key, int):
            return list(self.values())[key]
        return super().__getitem__(key)


class _MysqlResult:
    """Eagerly-fetched result set so the connection lock can be released."""
    def __init__(self, rows, rowcount, lastrowid):
        self._rows    = [_MysqlRow(r) for r in rows]
        self.rowcount = rowcount
        self.lastrowid = lastrowid
        self._pos     = 0

    def fetchone(self):
        if self._pos >= len(self._rows):
            return None
        row = self._rows[self._pos]
        self._pos += 1
        return row

    def fetchall(self):
        result = self._rows[self._pos:]
        self._pos = len(self._rows)
        return result

    def __iter__(self):
        return iter(self._rows)


class DBWrapper:
    """sqlite3-compatible wrapper that works over SQLite or PyMySQL."""

    def __init__(self, conn, driver: str):
        self._conn   = conn
        self._driver = driver   # "sqlite" | "mysql"
        self._lock   = threading.Lock()

    def _fix(self, sql: str) -> str:
        if self._driver != "mysql":
            return sql
        sql = sql.replace("?", "%s")
        sql = re.sub(r'\bINSERT\s+OR\s+IGNORE\b', 'INSERT IGNORE', sql, flags=re.IGNORECASE)
        # `key` is a reserved word in MySQL/MariaDB; quote it everywhere it
        # appears as a column identifier (word boundary keeps key_pool intact)
        sql = re.sub(r'\bkey\b', '`key`', sql)
        return sql

    def execute(self, sql: str, params=()):
        if self._driver == "mysql":
            with self._lock:
                self._conn.ping(reconnect=True)
                cur = self._conn.cursor()
                cur.execute(self._fix(sql), params or ())
                rows     = cur.fetchall()
                rowcount = cur.rowcount
                lastrow  = cur.lastrowid
                self._conn.commit()
            return _MysqlResult(rows, rowcount, lastrow)
        return self._conn.execute(sql, params)

    def executemany(self, sql: str, seq):
        if self._driver == "mysql":
            with self._lock:
                self._conn.ping(reconnect=True)
                cur = self._conn.cursor()
                cur.executemany(self._fix(sql), seq)
                self._conn.commit()
            return None
        return self._conn.executemany(sql, seq)

    def commit(self):
        if self._driver == "sqlite":
            self._conn.commit()

    def close(self):
        self._conn.close()


_MYSQL_TABLES = [
    """CREATE TABLE IF NOT EXISTS users (
        discord_id      VARCHAR(64) PRIMARY KEY,
        `key`           VARCHAR(128) UNIQUE NOT NULL,
        hwid            VARCHAR(64),
        product         VARCHAR(32) NOT NULL DEFAULT 'private',
        status          VARCHAR(32) NOT NULL DEFAULT 'active',
        registered_at   VARCHAR(64) NOT NULL,
        expires_at      VARCHAR(64),
        hwid_resets     INT NOT NULL DEFAULT 0,
        last_seen       VARCHAR(64),
        ip_last         VARCHAR(64),
        notes           TEXT,
        ban_reason      TEXT,
        fac_reset_auth  INT NOT NULL DEFAULT 0,
        fac_auth_key    TEXT
    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4""",

    """CREATE TABLE IF NOT EXISTS key_pool (
        `key`       VARCHAR(128) PRIMARY KEY,
        product     VARCHAR(32) NOT NULL DEFAULT 'private',
        visibility  VARCHAR(32) NOT NULL DEFAULT 'private',
        created_at  VARCHAR(64) NOT NULL,
        expires_at  VARCHAR(64),
        claimed     INT NOT NULL DEFAULT 0,
        created_by  VARCHAR(64),
        notes       TEXT
    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4""",

    """CREATE TABLE IF NOT EXISTS hwid_bans (
        hwid        VARCHAR(128) PRIMARY KEY,
        reason      TEXT,
        banned_at   VARCHAR(64) NOT NULL,
        banned_by   VARCHAR(64)
    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4""",

    """CREATE TABLE IF NOT EXISTS audit_log (
        id          INT NOT NULL AUTO_INCREMENT,
        timestamp   VARCHAR(64) NOT NULL,
        action      VARCHAR(64) NOT NULL,
        actor_id    VARCHAR(64),
        target_id   VARCHAR(64),
        ip          VARCHAR(64),
        detail      TEXT,
        PRIMARY KEY (id)
    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4""",

    """CREATE TABLE IF NOT EXISTS login_log (
        id          INT NOT NULL AUTO_INCREMENT,
        discord_id  VARCHAR(64) NOT NULL,
        hwid        VARCHAR(64),
        ip          VARCHAR(64),
        timestamp   VARCHAR(64) NOT NULL,
        product     VARCHAR(64),
        status      VARCHAR(32) NOT NULL DEFAULT 'ok',
        PRIMARY KEY (id)
    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4""",

    """CREATE TABLE IF NOT EXISTS event_log (
        id          INT NOT NULL AUTO_INCREMENT,
        discord_id  VARCHAR(64) NOT NULL,
        `key`       VARCHAR(128),
        event_type  VARCHAR(64) NOT NULL,
        ip          VARCHAR(64),
        hwid        VARCHAR(64),
        product     VARCHAR(64),
        note        TEXT,
        system_info TEXT,
        timestamp   VARCHAR(64) NOT NULL,
        PRIMARY KEY (id)
    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4""",
]


def init_db(path: str) -> DBWrapper:
    mysql_host = CONFIG.get("mysql_host", "")
    if mysql_host and _PYMYSQL_OK:
        conn = pymysql.connect(
            host=mysql_host,
            port=int(CONFIG.get("mysql_port", 3306)),
            user=CONFIG.get("mysql_user", ""),
            password=CONFIG.get("mysql_pass", ""),
            database=CONFIG.get("mysql_db", ""),
            charset="utf8mb4",
            cursorclass=pymysql.cursors.DictCursor,
            autocommit=False,
        )
        wrapper = DBWrapper(conn, "mysql")
        with conn.cursor() as cur:
            for ddl in _MYSQL_TABLES:
                cur.execute(ddl)
        conn.commit()
        _migrate(wrapper, "ALTER TABLE users ADD COLUMN fac_reset_auth INT NOT NULL DEFAULT 0")
        _migrate(wrapper, "ALTER TABLE users ADD COLUMN fac_auth_key TEXT")
        _migrate(wrapper, "ALTER TABLE key_pool ADD COLUMN visibility VARCHAR(32) NOT NULL DEFAULT 'private'")
        log.info("Database ready: MariaDB %s/%s", mysql_host, CONFIG.get("mysql_db", ""))
        return wrapper

    # SQLite fallback
    os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
    conn = sqlite3.connect(path, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA foreign_keys=ON")
    conn.executescript("""
        CREATE TABLE IF NOT EXISTS users (
            discord_id      TEXT PRIMARY KEY,
            key             TEXT UNIQUE NOT NULL,
            hwid            TEXT,
            product         TEXT NOT NULL DEFAULT 'private',
            status          TEXT NOT NULL DEFAULT 'active',
            registered_at   TEXT NOT NULL,
            expires_at      TEXT,
            hwid_resets     INTEGER NOT NULL DEFAULT 0,
            last_seen       TEXT,
            ip_last         TEXT,
            notes           TEXT,
            ban_reason      TEXT,
            fac_reset_auth  INTEGER NOT NULL DEFAULT 0,
            fac_auth_key    TEXT
        );
        CREATE TABLE IF NOT EXISTS key_pool (
            key         TEXT PRIMARY KEY,
            product     TEXT NOT NULL DEFAULT 'private',
            visibility  TEXT NOT NULL DEFAULT 'private',
            created_at  TEXT NOT NULL,
            expires_at  TEXT,
            claimed     INTEGER NOT NULL DEFAULT 0,
            created_by  TEXT,
            notes       TEXT
        );
        CREATE TABLE IF NOT EXISTS hwid_bans (
            hwid        TEXT PRIMARY KEY,
            reason      TEXT,
            banned_at   TEXT NOT NULL,
            banned_by   TEXT
        );
        CREATE TABLE IF NOT EXISTS audit_log (
            id          INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp   TEXT NOT NULL,
            action      TEXT NOT NULL,
            actor_id    TEXT,
            target_id   TEXT,
            ip          TEXT,
            detail      TEXT
        );
        CREATE TABLE IF NOT EXISTS login_log (
            id          INTEGER PRIMARY KEY AUTOINCREMENT,
            discord_id  TEXT NOT NULL,
            hwid        TEXT,
            ip          TEXT,
            timestamp   TEXT NOT NULL,
            product     TEXT,
            status      TEXT NOT NULL DEFAULT 'ok'
        );
        CREATE TABLE IF NOT EXISTS event_log (
            id          INTEGER PRIMARY KEY AUTOINCREMENT,
            discord_id  TEXT NOT NULL,
            key         TEXT,
            event_type  TEXT NOT NULL,
            ip          TEXT,
            hwid        TEXT,
            product     TEXT,
            note        TEXT,
            system_info TEXT,
            timestamp   TEXT NOT NULL
        );
    """)
    conn.commit()
    wrapper = DBWrapper(conn, "sqlite")
    _migrate(wrapper, "ALTER TABLE users ADD COLUMN fac_reset_auth INTEGER NOT NULL DEFAULT 0")
    _migrate(wrapper, "ALTER TABLE users ADD COLUMN fac_auth_key TEXT")
    _migrate(wrapper, "ALTER TABLE key_pool ADD COLUMN visibility TEXT NOT NULL DEFAULT 'private'")
    log.info("Database ready (SQLite): %s", path)
    return wrapper


def _migrate(db: DBWrapper, sql: str):
    try:
        db.execute(sql)
    except Exception:
        pass


DB: DBWrapper = None

# â"€â"€â"€ UTILS â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€

def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()

def fmt_dt(iso: Optional[str]) -> str:
    if not iso:
        return "Never"
    try:
        return datetime.fromisoformat(iso).strftime("%Y-%m-%d")
    except Exception:
        return iso[:10]

def fmt_ts(iso: Optional[str]) -> str:
    if not iso:
        return "N/A"
    try:
        return datetime.fromisoformat(iso).strftime("%Y-%m-%d %H:%M UTC")
    except Exception:
        return iso[:16]

def hash_hwid(raw: str) -> str:
    return hashlib.sha256(raw.strip().lower().encode()).hexdigest()

def gen_key(prefix: str = "VD", segments: int = 3, seg_len: int = 4) -> str:
    charset = string.ascii_uppercase + string.digits
    parts = ["".join(secrets.choice(charset) for _ in range(seg_len)) for _ in range(segments)]
    return f"{prefix}-" + "-".join(parts)

def gen_fac_key() -> str:
    charset = string.ascii_uppercase + string.digits
    token = "".join(secrets.choice(charset) for _ in range(16))
    return f"FAC-{token[:4]}-{token[4:8]}-{token[8:12]}-{token[12:16]}"

def is_expired(row) -> bool:
    if not row["expires_at"]:
        return False
    try:
        return datetime.now(timezone.utc) > datetime.fromisoformat(row["expires_at"])
    except Exception:
        return False

def effective_status(row) -> str:
    if row["status"] in ("banned", "revoked"):
        return row["status"]
    if is_expired(row):
        return "expired"
    return row["status"]

def status_color(s: str) -> discord.Color:
    return {
        "active":  discord.Color.green(),
        "banned":  discord.Color.red(),
        "revoked": discord.Color.dark_gray(),
        "expired": discord.Color.orange(),
    }.get(s, discord.Color.blurple())

def status_emoji(s: str) -> str:
    return {
        "active":  "ðŸŸ¢",
        "banned":  "ðŸ”´",
        "revoked": "âš«",
        "expired": "ðŸŸ ",
    }.get(s, "â“")

def audit(action: str, actor_id: str = None, target_id: str = None,
          ip: str = None, detail: str = None):
    DB.execute(
        "INSERT INTO audit_log (timestamp,action,actor_id,target_id,ip,detail) VALUES (?,?,?,?,?,?)",
        (now_iso(), action, actor_id, target_id, ip, detail)
    )
    DB.commit()

def parse_date(s: str) -> Optional[str]:
    try:
        datetime.strptime(s, "%Y-%m-%d")
        return s + "T00:00:00+00:00"
    except ValueError:
        return None

# â"€â"€â"€ EMBED HELPERS â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€

def ts() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")

def err_embed(title: str, description: str) -> discord.Embed:
    return discord.Embed(title=title, description=description, color=discord.Color.red())

def warn_embed(title: str, description: str) -> discord.Embed:
    return discord.Embed(title=title, description=description, color=discord.Color.orange())

def ok_embed(title: str, description: str = None) -> discord.Embed:
    return discord.Embed(title=title, description=description, color=discord.Color.green())

# â"€â"€â"€ WEBHOOK LOGGING â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€

async def _send_webhook(url: str, embed: discord.Embed):
    """POST an embed to a Discord webhook URL."""
    if not url:
        return
    try:
        async with aiohttp.ClientSession() as session:
            await session.post(
                url,
                json={"embeds": [embed.to_dict()]},
                headers={"Content-Type": "application/json"},
            )
    except Exception as ex:
        log.warning("Webhook send failed: %s", ex)


def _fire_webhook(url: str, embed: discord.Embed):
    """Thread-safe webhook dispatch - call from the HTTP handler thread."""
    if not url or not BOT or not BOT.loop:
        return
    asyncio.run_coroutine_threadsafe(_send_webhook(url, embed), BOT.loop)


# â"€â"€â"€ BOT â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€

class KeyLock(commands.Bot):
    def __init__(self):
        intents = discord.Intents.default()
        intents.members = True
        intents.message_content = False
        super().__init__(command_prefix="kl!", intents=intents)

    async def start(self, token: str, **kwargs):
        try:
            await super().start(token, **kwargs)
        except discord.errors.PrivilegedIntentsRequired:
            log.warning("Server Members Intent not enabled - retrying without it")
            self.intents.members = False
            await super().start(token, **kwargs)

    async def setup_hook(self):
        if CONFIG["guild_id"]:
            g = discord.Object(id=CONFIG["guild_id"])
            self.tree.copy_global_to(guild=g)
        expire_checker.start()

        # Suppress stale-interaction errors (40060 = already acked, 10062 = expired)
        # Both happen when two bot instances are running simultaneously.
        @self.tree.error
        async def _tree_error(interaction: discord.Interaction,
                              error: app_commands.AppCommandError):
            if isinstance(error, discord.errors.HTTPException) and \
               error.code in (40060, 10062):
                return
            if isinstance(error, app_commands.CommandSignatureMismatch):
                e = err_embed("Command Updated",
                              "This command was recently updated. Please try again.")
                try:
                    if interaction.response.is_done():
                        await interaction.followup.send(embed=e, ephemeral=True)
                    else:
                        await interaction.response.send_message(embed=e, ephemeral=True)
                except Exception:
                    pass
                return
            # re-raise everything else into on_app_command_error
            await self.on_app_command_error(interaction, error)

    async def on_ready(self):
        log.info("KeyLock online: %s (%d)", self.user, self.user.id)
        await self.change_presence(
            activity=discord.Activity(type=discord.ActivityType.watching, name="the vault")
        )
        try:
            if CONFIG["guild_id"]:
                # Guild sync â€” instant, commands appear immediately
                g = discord.Object(id=CONFIG["guild_id"])
                self.tree.clear_commands(guild=g)
                self.tree.copy_global_to(guild=g)
                synced = await self.tree.sync(guild=g)
                log.info("Commands synced to guild %d: %d command(s)", CONFIG["guild_id"], len(synced))
            else:
                # Global sync â€” no GUILD_ID set, takes ~1 hour to propagate
                synced = await self.tree.sync()
                log.info("Commands synced globally: %d command(s) (up to 1 hour to appear)", len(synced))
        except discord.errors.Forbidden:
            log.error(
                "Command sync FAILED (403 Missing Access) â€” the bot is not authorized "
                "for slash commands in this guild.\n"
                "ACTION REQUIRED: Re-invite the bot using this URL:\n%s",
                discord.utils.oauth_url(
                    self.user.id,
                    permissions=discord.Permissions(
                        send_messages=True, embed_links=True,
                        manage_roles=True, read_messages=True,
                        use_application_commands=True,
                    ),
                    scopes=("bot", "applications.commands"),
                )
            )
        except Exception as e:
            log.error("Command sync failed: %s", e)
        perms = discord.Permissions(
            send_messages=True, embed_links=True,
            manage_roles=True, read_messages=True,
            use_application_commands=True,
        )
        url = discord.utils.oauth_url(self.user.id, permissions=perms)
        log.info("INVITE URL: %s", url)

    async def log_embed(self, embed: discord.Embed):
        """Send to the Discord log channel AND the admin webhook."""
        ch = self.get_channel(CONFIG["log_channel_id"])
        if ch:
            try:
                await ch.send(embed=embed)
            except Exception as ex:
                log.warning("Log channel send failed: %s", ex)
        await _send_webhook(CONFIG["webhook_admin"], embed)

    async def loader_log_embed(self, embed: discord.Embed):
        """Send to the loader log channel AND the loader webhook."""
        ch = self.get_channel(CONFIG["loader_log_channel_id"]) or \
             self.get_channel(CONFIG["log_channel_id"])
        if ch:
            try:
                await ch.send(embed=embed)
            except Exception as ex:
                log.warning("Loader log send failed: %s", ex)
        await _send_webhook(CONFIG["webhook_loader"], embed)

    async def on_app_command_error(self, interaction: discord.Interaction,
                                   error: app_commands.AppCommandError):
        if isinstance(error, app_commands.CheckFailure):
            return
        log.error("Slash /%s: %s",
                  interaction.command.name if interaction.command else "?", error)
        e = err_embed("Something went wrong",
                      "An internal error occurred. Try again or contact an admin.")
        try:
            if interaction.response.is_done():
                await interaction.followup.send(embed=e, ephemeral=True)
            else:
                await interaction.response.send_message(embed=e, ephemeral=True)
        except Exception:
            pass


BOT: KeyLock = None

# â"€â"€â"€ ADMIN CHECK â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€

def admin_only():
    async def predicate(i: discord.Interaction) -> bool:
        rid = CONFIG["admin_role_id"]
        if rid:
            role = i.guild.get_role(rid)
            if role and role in i.user.roles:
                return True
        elif i.user.guild_permissions.administrator:
            return True
        e = err_embed("Access Denied", "You don't have permission to use this command.")
        try:
            if not i.response.is_done():
                await i.response.send_message(embed=e, ephemeral=True)
            else:
                await i.followup.send(embed=e, ephemeral=True)
        except Exception:
            pass
        return False
    return app_commands.check(predicate)

# â"€â"€â"€ BACKGROUND TASK â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€

@tasks.loop(hours=1)
async def expire_checker():
    rows = DB.execute(
        "SELECT * FROM users WHERE status='active' AND expires_at IS NOT NULL"
    ).fetchall()
    guild = BOT.get_guild(CONFIG["guild_id"])
    if not guild:
        return
    for row in rows:
        if is_expired(row):
            DB.execute(
                "UPDATE users SET status='revoked', ban_reason='Auto: expired' WHERE discord_id=?",
                (row["discord_id"],)
            )
            DB.commit()
            audit("AUTO_EXPIRE", target_id=row["discord_id"],
                  detail=f"expired at {row['expires_at']}")
            try:
                member = await guild.fetch_member(int(row["discord_id"]))
                vr = guild.get_role(CONFIG["verified_role_id"])
                if vr and vr in member.roles:
                    await member.remove_roles(vr, reason="License expired")
            except Exception:
                pass

# â"€â"€â"€ USER COMMANDS â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€

@app_commands.command(
    name="register",
    description="Activate your license key and bind your HWID to your Discord account.",
)
@app_commands.describe(
    key="Your license key (from the seller)",
    hwid="Your Hardware ID (shown in the launcher)",
)
async def cmd_register(i: discord.Interaction, key: str, hwid: str):
    await i.response.defer(ephemeral=True)
    did = str(i.user.id)

    if DB.execute("SELECT 1 FROM users WHERE discord_id=?", (did,)).fetchone():
        await i.followup.send(embed=warn_embed(
            "Already Registered",
            "You already have an active license on this account.\nRun `/mystatus` to view it.",
        ), ephemeral=True)
        return

    pool = DB.execute(
        "SELECT * FROM key_pool WHERE key=? AND claimed=0",
        (key.strip().upper(),)
    ).fetchone()
    if not pool:
        audit("REGISTER_FAIL_BAD_KEY", actor_id=did, detail=f"key={key[:20]}")
        await i.followup.send(embed=err_embed(
            "Invalid Key",
            "That key doesn't exist or has already been used.\nContact support if you believe this is an error.",
        ), ephemeral=True)
        return

    if DB.execute("SELECT 1 FROM users WHERE key=?", (key.strip().upper(),)).fetchone():
        audit("REGISTER_FAIL_KEY_TAKEN", actor_id=did)
        await i.followup.send(embed=err_embed(
            "Key Already Claimed",
            "That key is registered to another account. Contact support.",
        ), ephemeral=True)
        return

    hashed = hash_hwid(hwid)
    if DB.execute("SELECT 1 FROM hwid_bans WHERE hwid=?", (hashed,)).fetchone():
        audit("REGISTER_FAIL_HWID_BANNED", actor_id=did)
        await i.followup.send(embed=err_embed(
            "Hardware Banned",
            "Your hardware ID is on the ban list. Contact support to appeal.",
        ), ephemeral=True)
        return

    if pool["expires_at"]:
        try:
            if datetime.now(timezone.utc) > datetime.fromisoformat(pool["expires_at"]):
                await i.followup.send(embed=warn_embed(
                    "Key Expired",
                    "That key expired before activation. Contact support for a replacement.",
                ), ephemeral=True)
                return
        except Exception:
            pass

    fac_key = gen_fac_key()
    DB.execute(
        "INSERT INTO users "
        "(discord_id,key,hwid,product,status,registered_at,expires_at,fac_auth_key) "
        "VALUES (?,?,?,?,?,?,?,?)",
        (did, key.strip().upper(), hashed, pool["product"], "active",
         now_iso(), pool["expires_at"], fac_key)
    )
    DB.execute("UPDATE key_pool SET claimed=1 WHERE key=?", (key.strip().upper(),))
    DB.commit()

    try:
        vr = i.guild.get_role(CONFIG["verified_role_id"])
        if vr:
            await i.user.add_roles(vr, reason="KeyLock: registered")
    except Exception as ex:
        log.warning("Role grant failed: %s", ex)

    audit("REGISTER_SUCCESS", actor_id=did,
          detail=f"key={key[:20]} product={pool['product']}")

    prod_icon = "ðŸŒ" if pool["product"] == "public" else "ðŸ”’"
    e = discord.Embed(
        title="License Activated",
        description="Your key has been validated and your HWID is now bound to this account.",
        color=discord.Color.green(),
    )
    e.add_field(name="Product", value=f"{prod_icon} {pool['product']}", inline=True)
    e.add_field(name="Expires", value=fmt_dt(pool["expires_at"]), inline=True)
    e.add_field(name="â€‹", value="â€‹", inline=True)
    e.add_field(
        name="FAC Auth Key",
        value=f"`{fac_key}`\nSave this. You'll need it for hardware resets.",
        inline=False,
    )
    e.set_footer(text=f"ID: {i.user.id}")
    await i.followup.send(embed=e, ephemeral=True)

    log_e = discord.Embed(
        title="New Registration",
        description=f"<@{did}> (`{did}`) activated a new license.",
        color=discord.Color.green(),
    )
    log_e.add_field(name="Product", value=f"{prod_icon} {pool['product']}", inline=True)
    log_e.add_field(name="Expires", value=fmt_dt(pool["expires_at"]), inline=True)
    log_e.add_field(name="FAC Auth Key", value=f"`{fac_key}`", inline=False)
    log_e.set_footer(text=ts())
    await BOT.log_embed(log_e)


@app_commands.command(name="mystatus", description="Check your license status.")
async def cmd_mystatus(i: discord.Interaction):
    await i.response.defer(ephemeral=True)
    row = DB.execute("SELECT * FROM users WHERE discord_id=?", (str(i.user.id),)).fetchone()
    if not row:
        await i.followup.send(embed=err_embed(
            "Not Registered",
            "You don't have a license on this account. Contact an admin.",
        ), ephemeral=True)
        return
    s = effective_status(row)
    prod_icon = "ðŸŒ" if row["product"] == "public" else "ðŸ”’"
    e = discord.Embed(title="Your License", color=status_color(s))
    e.add_field(name="Status",    value=f"{status_emoji(s)} {s.upper()}", inline=True)
    e.add_field(name="Product",   value=f"{prod_icon} {row['product']}",  inline=True)
    e.add_field(name="Expires",   value=fmt_dt(row["expires_at"]),         inline=True)
    e.add_field(name="Registered",value=fmt_dt(row["registered_at"]),      inline=True)
    e.add_field(name="Last Seen", value=fmt_ts(row["last_seen"]),           inline=True)
    e.add_field(name="â€‹",    value="â€‹",                           inline=True)
    if row["ban_reason"]:
        e.add_field(name="Reason", value=row["ban_reason"], inline=False)
    e.set_footer(text=f"ID: {i.user.id}")
    await i.followup.send(embed=e, ephemeral=True)

# â"€â"€â"€ ADMIN AUTOCOMPLETE â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€

async def autocomplete_duration(i: discord.Interaction, current: str):
    options = ["1day","3days","1week","2weeks","1month","3months","6months","1year","lifetime"]
    try:
        return [app_commands.Choice(name=o, value=o) for o in options if current.lower() in o]
    except Exception:
        return []

async def autocomplete_product(i: discord.Interaction, current: str):
    options = ["private", "public"]
    try:
        return [app_commands.Choice(name=o, value=o) for o in options if current.lower() in o]
    except Exception:
        return []

PRODUCT_ICONS: dict = {
    "private":  "ðŸ”’",
    "public":   "ðŸŒ",
    "lifetime": "â™¾ï¸",
    "trial":    "â³",
    "default":  "ðŸ”‘",
}

DURATION_PRESETS = {
    "1day":    timedelta(days=1),
    "3days":   timedelta(days=3),
    "1week":   timedelta(weeks=1),
    "2weeks":  timedelta(weeks=2),
    "1month":  timedelta(days=30),
    "3months": timedelta(days=90),
    "6months": timedelta(days=180),
    "1year":   timedelta(days=365),
    "lifetime": None,
}

# â"€â"€â"€ ADMIN COMMANDS â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€

@app_commands.command(name="keygen",
    description="[ADMIN] Generate a license key and optionally DM it to a user.")
@app_commands.describe(
    product="private or public",
    duration="How long the key is valid",
    deliver_to="DM the key directly to this user",
    notes="Admin notes attached to this key",
)
@app_commands.autocomplete(duration=autocomplete_duration, product=autocomplete_product)
@admin_only()
async def cmd_keygen(i: discord.Interaction,
                     product: str = "private",
                     duration: Optional[str] = "lifetime",
                     deliver_to: Optional[discord.Member] = None,
                     notes: Optional[str] = None):
    try:
        await i.response.defer(ephemeral=True)
    except discord.errors.NotFound:
        # Interaction expired (10062) â€” usually means a duplicate bot instance
        # responded first. Nothing to do; skip silently.
        log.warning("keygen: interaction expired before defer (duplicate instance?)")
        return
    except discord.errors.HTTPException as e:
        log.error("keygen defer failed: %s", e)
        return

    prod = (product or "private").lower().strip()
    dur_key = (duration or "lifetime").lower().replace(" ", "")
    if dur_key not in DURATION_PRESETS:
        opts = ", ".join(f"`{k}`" for k in DURATION_PRESETS)
        await i.followup.send(embed=err_embed("Invalid Duration", f"Choose one of: {opts}"),
                               ephemeral=True)
        return

    delta = DURATION_PRESETS[dur_key]
    exp_iso = None
    expires_label = "Lifetime"
    if delta is not None:
        exp_dt = datetime.now(timezone.utc) + delta
        exp_iso = exp_dt.isoformat()
        expires_label = exp_dt.strftime("%Y-%m-%d")

    vis = "public" if prod == "public" else "private"
    k = gen_key(CONFIG["key_prefix"])
    DB.execute(
        "INSERT OR IGNORE INTO key_pool "
        "(key,product,visibility,created_at,expires_at,created_by,notes) VALUES (?,?,?,?,?,?,?)",
        (k, prod, vis, now_iso(), exp_iso, str(i.user.id), notes)
    )
    DB.commit()
    audit("KEYGEN", actor_id=str(i.user.id), detail=f"product={prod} duration={dur_key}")

    prod_icon = "ðŸŒ" if prod == "public" else "ðŸ”’"
    dm_status = None
    if deliver_to:
        dm_embed = discord.Embed(
            title="Your License Key",
            description="Open the loader and enter this key to activate your license.",
            color=discord.Color.from_rgb(32, 34, 37),
        )
        dm_embed.add_field(name="Key",       value=f"```{k}```", inline=False)
        dm_embed.add_field(name="Product",   value=f"{prod_icon} {prod}", inline=True)
        dm_embed.add_field(name="Valid For", value=expires_label, inline=True)
        dm_embed.set_footer(text="Keep this key private.")
        try:
            await deliver_to.send(embed=dm_embed)
            dm_status = f"Delivered to {deliver_to.mention}"
            audit("KEY_DELIVERED", actor_id=str(i.user.id), target_id=str(deliver_to.id),
                  detail=f"key={k[:20]} product={prod}")
        except discord.Forbidden:
            dm_status = f"DM failed â€” {deliver_to.mention} has DMs closed"
        except Exception as e:
            dm_status = f"DM failed â€” {e}"

    result = discord.Embed(
        title="Key Generated",
        description=f"New `{prod}` key added to the pool.",
        color=discord.Color.green(),
    )
    result.add_field(name="Product",     value=f"{prod_icon} `{prod}`", inline=True)
    result.add_field(name="Valid For",   value=f"`{expires_label}`",    inline=True)
    result.add_field(name="â€‹",      value="â€‹",                 inline=True)
    result.add_field(name="License Key", value=f"```\n{k}\n```",        inline=False)
    if dm_status:
        result.add_field(name="Delivery", value=dm_status, inline=False)
    if notes:
        result.add_field(name="Notes", value=notes, inline=False)
    result.set_footer(text=f"By {i.user} â€” {ts()}")

    await i.followup.send(embed=result, ephemeral=True)
    await BOT.log_embed(result)


@app_commands.command(name="lookup",
    description="[ADMIN] Look up a user by Discord mention, ID, or license key.")
@app_commands.describe(query="@mention, Discord ID, or license key")
@admin_only()
async def cmd_lookup(i: discord.Interaction, query: str):
    await i.response.defer(ephemeral=True)
    clean = query.strip().lstrip("<@!").rstrip(">")
    row = (
        DB.execute("SELECT * FROM users WHERE discord_id=?", (clean,)).fetchone() or
        DB.execute("SELECT * FROM users WHERE key=?", (query.strip().upper(),)).fetchone()
    )
    if not row:
        await i.followup.send(embed=err_embed("Not Found", f"No user matched `{query}`."),
                               ephemeral=True)
        return

    did = row["discord_id"]
    s = effective_status(row)
    total_ok  = DB.execute("SELECT COUNT(*) FROM login_log WHERE discord_id=? AND status='ok'", (did,)).fetchone()[0]
    total_all = DB.execute("SELECT COUNT(*) FROM login_log WHERE discord_id=?", (did,)).fetchone()[0]
    failed = total_all - total_ok

    all_ips = DB.execute(
        "SELECT DISTINCT ip FROM login_log WHERE discord_id=? AND ip IS NOT NULL", (did,)
    ).fetchall()
    ip_list = [r["ip"] for r in all_ips]

    alts: list = []
    if ip_list:
        placeholders = ",".join("?" * len(ip_list))
        alt_rows = DB.execute(
            f"SELECT DISTINCT discord_id FROM login_log WHERE ip IN ({placeholders}) AND discord_id != ?",
            ip_list + [did]
        ).fetchall()
        alts = [r["discord_id"] for r in alt_rows]

    hwid_alts: list = []
    if row["hwid"]:
        hwid_rows = DB.execute(
            "SELECT discord_id FROM users WHERE hwid=? AND discord_id != ?",
            (row["hwid"], did)
        ).fetchall()
        hwid_alts = [r["discord_id"] for r in hwid_rows]

    recent = DB.execute(
        "SELECT status, ip, timestamp FROM login_log WHERE discord_id=? ORDER BY id DESC LIMIT 5",
        (did,)
    ).fetchall()
    audit_rows = DB.execute(
        "SELECT action, timestamp FROM audit_log WHERE target_id=? ORDER BY id DESC LIMIT 5", (did,)
    ).fetchall()

    try:
        member = await i.guild.fetch_member(int(did))
        disc_str = f"<@{did}> (`{member}` / `{did}`)"
        joined   = member.joined_at.strftime("%Y-%m-%d") if member.joined_at else "Unknown"
        created  = member.created_at.strftime("%Y-%m-%d")
        roles_str = ", ".join(r.name for r in member.roles if r.name != "@everyone") or "None"
        avatar_url = member.display_avatar.url
    except Exception:
        disc_str, joined, created, roles_str, avatar_url = (
            f"<@{did}> (`{did}`)", "Not in server", "Unknown", "N/A", None
        )

    prod_icon = PRODUCT_ICONS.get(row["product"], "ðŸ”‘")
    flags = []
    if alts or hwid_alts:
        flags.append(f"âš ï¸ {len(alts)} IP-shared / {len(hwid_alts)} HWID-shared account(s)")
    if failed > 5:
        flags.append(f"âš ï¸ {failed} failed login attempt(s)")
    if len(ip_list) > 3:
        flags.append(f"âš ï¸ {len(ip_list)} unique IPs on record")

    desc = disc_str + ("\n\n" + "\n".join(flags) if flags else "")
    e = discord.Embed(title="User Lookup", description=desc, color=status_color(s))
    if avatar_url:
        e.set_thumbnail(url=avatar_url)

    e.add_field(name="Status",    value=f"{status_emoji(s)} {s.upper()}", inline=True)
    e.add_field(name="Product",   value=f"{prod_icon} {row['product']}",  inline=True)
    e.add_field(name="Expires",   value=fmt_dt(row["expires_at"]),         inline=True)
    e.add_field(name="Registered",value=fmt_dt(row["registered_at"]),      inline=True)
    e.add_field(name="Last Seen", value=fmt_ts(row["last_seen"]),           inline=True)
    e.add_field(name="Last IP",   value=f"`{row['ip_last']}`" if row["ip_last"] else "N/A", inline=True)

    hwid_val = f"Bound â€” {row['hwid_resets']} reset(s) used" if row["hwid"] else "Not bound"
    fac_val  = (
        f"{'âœ…' if row['fac_reset_auth'] else 'âŒ'}  Key: `{row['fac_auth_key']}`"
        if row["fac_auth_key"] else ("âœ… Authorized" if row["fac_reset_auth"] else "âŒ Not authorized")
    )
    sess_val = f"{total_ok} ok / {failed} failed / {len(ip_list)} unique IP(s)"
    e.add_field(name="HWID",      value=hwid_val,  inline=True)
    e.add_field(name="FAC Reset", value=fac_val,   inline=True)
    e.add_field(name="Sessions",  value=sess_val,  inline=True)
    e.add_field(name="Account Created", value=created,         inline=True)
    e.add_field(name="Server Joined",   value=joined,          inline=True)
    e.add_field(name="Roles",           value=roles_str[:100], inline=True)

    ip_str = "  ".join(f"`{ip}`" for ip in ip_list[:12]) if ip_list else "None on record"
    e.add_field(name=f"Known IPs ({len(ip_list)})", value=ip_str, inline=False)

    if alts:
        e.add_field(name=f"IP-Shared ({len(alts)})",
                    value=" ".join(f"<@{a}>" for a in alts[:8]), inline=False)
    if hwid_alts:
        e.add_field(name=f"HWID-Shared ({len(hwid_alts)})",
                    value=" ".join(f"<@{a}>" for a in hwid_alts[:8]), inline=False)

    e.add_field(name="License Key", value=f"`{row['key']}`", inline=False)

    if recent:
        lines = []
        for r in recent:
            stamp = r["timestamp"][:16].replace("T", " ")
            lines.append(f"`{r['status']:15s}` {r['ip'] or 'N/A':>15s}  {stamp}")
        e.add_field(name="Recent Logins", value="```\n" + "\n".join(lines) + "\n```", inline=False)

    if audit_rows:
        a_lines = [f"`{r['action']}` â€” {r['timestamp'][:10]}" for r in audit_rows]
        e.add_field(name="Recent Actions", value="\n".join(a_lines), inline=False)

    if row["ban_reason"]:
        e.add_field(name="Ban Reason", value=row["ban_reason"], inline=False)
    if row["notes"]:
        e.add_field(name="Notes", value=f"```{row['notes'][-300:]}```", inline=False)

    e.set_footer(text=ts())
    await i.followup.send(embed=e, ephemeral=True)


@app_commands.command(name="ban",
    description="[ADMIN] Ban a user â€” blocks loader, bans HWID + IP, kicks from server.")
@app_commands.describe(user="Target user", reason="Ban reason")
@admin_only()
async def cmd_ban(i: discord.Interaction, user: discord.Member, reason: Optional[str] = None):
    await i.response.defer(ephemeral=True)
    did = str(user.id)
    row = DB.execute("SELECT * FROM users WHERE discord_id=?", (did,)).fetchone()
    if not row:
        await i.followup.send(embed=err_embed("Not Registered", "That user has no license record."),
                               ephemeral=True)
        return

    ban_reason = reason or "No reason given"
    DB.execute("UPDATE users SET status='banned', ban_reason=? WHERE discord_id=?", (ban_reason, did))

    hwid_banned = False
    if row["hwid"]:
        try:
            DB.execute(
                "INSERT OR IGNORE INTO hwid_bans (hwid,reason,banned_at,banned_by) VALUES (?,?,?,?)",
                (row["hwid"], f"Auto: user ban â€” {ban_reason}", now_iso(), str(i.user.id))
            )
            hwid_banned = True
        except Exception:
            pass

    ip_banned = False
    if row["ip_last"]:
        try:
            DB.execute(
                "INSERT OR IGNORE INTO hwid_bans (hwid,reason,banned_at,banned_by) VALUES (?,?,?,?)",
                (f"IP:{row['ip_last']}", f"Auto: user ban â€” {ban_reason}", now_iso(), str(i.user.id))
            )
            ip_banned = True
        except Exception:
            pass

    DB.commit()

    try:
        vr = i.guild.get_role(CONFIG["verified_role_id"])
        br = i.guild.get_role(CONFIG["banned_role_id"])
        if vr and vr in user.roles:
            await user.remove_roles(vr, reason="KeyLock ban")
        if br:
            await user.add_roles(br, reason="KeyLock ban")
    except Exception:
        pass

    kicked = False
    try:
        await user.kick(reason=f"KeyLock ban: {ban_reason}")
        kicked = True
    except Exception as ex:
        log.warning("Kick failed for %s: %s", did, ex)

    audit("BAN", actor_id=str(i.user.id), target_id=did, detail=ban_reason)

    actions = ["License blocked"]
    if hwid_banned: actions.append("HWID banned")
    if ip_banned:   actions.append(f"IP banned (`{row['ip_last']}`)")
    if kicked:      actions.append("Kicked from server")

    e = discord.Embed(
        title="User Banned",
        description="\n".join(f"- {a}" for a in actions),
        color=discord.Color.red(),
    )
    e.add_field(name="User",      value=f"<@{did}> (`{did}`)", inline=False)
    e.add_field(name="Reason",    value=ban_reason,             inline=True)
    e.add_field(name="Banned By", value=str(i.user),            inline=True)
    e.set_footer(text=ts())
    await i.followup.send(embed=e, ephemeral=True)
    await BOT.log_embed(e)


@app_commands.command(name="unban", description="[ADMIN] Unban a user's license.")
@app_commands.describe(user="Target user")
@admin_only()
async def cmd_unban(i: discord.Interaction, user: discord.Member):
    await i.response.defer(ephemeral=True)
    did = str(user.id)
    if not DB.execute("SELECT 1 FROM users WHERE discord_id=?", (did,)).fetchone():
        await i.followup.send(embed=err_embed("Not Registered", "That user has no license record."),
                               ephemeral=True)
        return
    DB.execute("UPDATE users SET status='active', ban_reason=NULL WHERE discord_id=?", (did,))
    DB.commit()
    try:
        vr = i.guild.get_role(CONFIG["verified_role_id"])
        br = i.guild.get_role(CONFIG["banned_role_id"])
        if vr:
            await user.add_roles(vr, reason="KeyLock unban")
        if br and br in user.roles:
            await user.remove_roles(br, reason="KeyLock unban")
    except Exception:
        pass
    audit("UNBAN", actor_id=str(i.user.id), target_id=did)
    e = ok_embed("User Unbanned", "License restored to active. Verified role re-granted.")
    e.add_field(name="User",        value=f"<@{did}> (`{did}`)", inline=True)
    e.add_field(name="Unbanned By", value=str(i.user),            inline=True)
    e.set_footer(text=ts())
    await i.followup.send(embed=e, ephemeral=True)
    await BOT.log_embed(e)


@app_commands.command(name="revoke", description="[ADMIN] Permanently revoke a license.")
@app_commands.describe(user="Target user", reason="Reason")
@admin_only()
async def cmd_revoke(i: discord.Interaction, user: discord.Member, reason: Optional[str] = None):
    await i.response.defer(ephemeral=True)
    did = str(user.id)
    if not DB.execute("SELECT 1 FROM users WHERE discord_id=?", (did,)).fetchone():
        await i.followup.send(embed=err_embed("Not Registered", "That user has no license record."),
                               ephemeral=True)
        return
    DB.execute("UPDATE users SET status='revoked', ban_reason=? WHERE discord_id=?",
               (reason or "Revoked", did))
    DB.commit()
    try:
        vr = i.guild.get_role(CONFIG["verified_role_id"])
        if vr and vr in user.roles:
            await user.remove_roles(vr, reason="KeyLock revoke")
    except Exception:
        pass
    audit("REVOKE", actor_id=str(i.user.id), target_id=did, detail=reason)
    e = discord.Embed(
        title="License Revoked",
        description="License permanently revoked. Verified role removed.",
        color=discord.Color.dark_gray(),
    )
    e.add_field(name="User",       value=f"<@{did}> (`{did}`)", inline=False)
    e.add_field(name="Reason",     value=reason or "No reason given", inline=True)
    e.add_field(name="Revoked By", value=str(i.user), inline=True)
    e.set_footer(text=ts())
    await i.followup.send(embed=e, ephemeral=True)
    await BOT.log_embed(e)


@app_commands.command(name="addnote", description="[ADMIN] Append an admin note to a user.")
@app_commands.describe(user="Target user", note="Note text")
@admin_only()
async def cmd_addnote(i: discord.Interaction, user: discord.Member, note: str):
    await i.response.defer(ephemeral=True)
    did = str(user.id)
    row = DB.execute("SELECT notes FROM users WHERE discord_id=?", (did,)).fetchone()
    if not row:
        await i.followup.send(embed=err_embed("Not Registered", "That user has no license record."),
                               ephemeral=True)
        return
    stamp = f"[{now_iso()[:10]} â€” {i.user}] {note}"
    existing = row["notes"] or ""
    DB.execute("UPDATE users SET notes=? WHERE discord_id=?",
               ((existing + "\n" + stamp).strip(), did))
    DB.commit()
    audit("ADD_NOTE", actor_id=str(i.user.id), target_id=did, detail=note[:100])
    e = discord.Embed(title="Note Added", description=f"```{note[:300]}```",
                      color=discord.Color.blurple())
    e.add_field(name="User",     value=f"<@{did}> (`{did}`)", inline=True)
    e.add_field(name="Added By", value=str(i.user), inline=True)
    e.set_footer(text=ts())
    await i.followup.send(embed=e, ephemeral=True)


@app_commands.command(name="resethwid",
    description="[ADMIN] Force-reset or rebind a user's HWID.")
@app_commands.describe(user="Target user", new_hwid="New HWID to bind (blank = clear)")
@admin_only()
async def cmd_resethwid(i: discord.Interaction, user: discord.Member,
                        new_hwid: Optional[str] = None):
    await i.response.defer(ephemeral=True)
    did = str(user.id)
    if not DB.execute("SELECT 1 FROM users WHERE discord_id=?", (did,)).fetchone():
        await i.followup.send(embed=err_embed("Not Registered", "That user has no license record."),
                               ephemeral=True)
        return
    hashed = hash_hwid(new_hwid) if new_hwid else None
    DB.execute("UPDATE users SET hwid=?, hwid_resets=hwid_resets+1 WHERE discord_id=?",
               (hashed, did))
    DB.commit()
    audit("HWID_RESET_ADMIN", actor_id=str(i.user.id), target_id=did,
          detail="set" if hashed else "cleared")
    action_label = "Rebound" if hashed else "Cleared"
    e = discord.Embed(
        title=f"HWID {action_label}",
        description=(
            "Next loader launch will bind the new hardware ID."
            if hashed else
            "HWID cleared â€” user can bind a new machine on next launch."
        ),
        color=discord.Color.orange(),
    )
    e.add_field(name="User",     value=f"<@{did}> (`{did}`)", inline=True)
    e.add_field(name="Reset By", value=str(i.user), inline=True)
    e.set_footer(text=ts())
    await i.followup.send(embed=e, ephemeral=True)


@app_commands.command(name="hwid", description="[ADMIN] Ban or unban a hardware ID globally.")
@app_commands.describe(action="Action to perform", raw_hwid="Raw HWID string",
                       reason="Reason (required for ban)")
@app_commands.choices(action=[
    app_commands.Choice(name="ban   â€” block this HWID globally", value="ban"),
    app_commands.Choice(name="unban â€” remove the HWID ban",      value="unban"),
])
@admin_only()
async def cmd_hwid(i: discord.Interaction, action: str, raw_hwid: str,
                   reason: Optional[str] = None):
    await i.response.defer(ephemeral=True)
    hashed = hash_hwid(raw_hwid)
    if action == "ban":
        try:
            DB.execute(
                "INSERT INTO hwid_bans (hwid,reason,banned_at,banned_by) VALUES (?,?,?,?)",
                (hashed, reason or "No reason given", now_iso(), str(i.user.id))
            )
            DB.commit()
        except sqlite3.IntegrityError:
            await i.followup.send(embed=warn_embed("Already Banned",
                "That HWID is already on the ban list."), ephemeral=True)
            return
        audit("HWID_BAN", actor_id=str(i.user.id), detail=hashed[:16])
        e = discord.Embed(title="HWID Banned", color=discord.Color.red())
        e.add_field(name="Hash (truncated)", value=f"`{hashed[:24]}...`", inline=False)
        e.add_field(name="Reason",    value=reason or "None given", inline=True)
        e.add_field(name="Banned By", value=str(i.user), inline=True)
        e.set_footer(text=ts())
        await i.followup.send(embed=e, ephemeral=True)
        await BOT.log_embed(e)
    else:
        cur = DB.execute("DELETE FROM hwid_bans WHERE hwid=?", (hashed,))
        DB.commit()
        if cur.rowcount == 0:
            await i.followup.send(embed=err_embed("Not Found", "That HWID is not on the ban list."),
                                   ephemeral=True)
            return
        audit("HWID_UNBAN", actor_id=str(i.user.id), detail=hashed[:16])
        e = ok_embed("HWID Unbanned", "Hardware ID removed from the ban list.")
        e.add_field(name="Removed By", value=str(i.user), inline=True)
        e.set_footer(text=ts())
        await i.followup.send(embed=e, ephemeral=True)


@app_commands.command(name="extend",
    description="[ADMIN] Set or extend a user's expiry date.")
@app_commands.describe(user="Target user", expires="New expiry YYYY-MM-DD")
@admin_only()
async def cmd_extend(i: discord.Interaction, user: discord.Member, expires: str):
    await i.response.defer(ephemeral=True)
    exp_iso = parse_date(expires)
    if not exp_iso:
        await i.followup.send(embed=err_embed("Invalid Date", "Use format `YYYY-MM-DD`."),
                               ephemeral=True)
        return
    did = str(user.id)
    if not DB.execute("SELECT 1 FROM users WHERE discord_id=?", (did,)).fetchone():
        await i.followup.send(embed=err_embed("Not Registered", "That user has no license record."),
                               ephemeral=True)
        return
    DB.execute(
        "UPDATE users SET expires_at=?, status='active', ban_reason=NULL WHERE discord_id=?",
        (exp_iso, did)
    )
    DB.commit()
    audit("EXTEND", actor_id=str(i.user.id), target_id=did, detail=f"new_expiry={expires}")
    e = ok_embed("Expiry Updated", "License set to active with the new expiry date.")
    e.add_field(name="User",       value=f"<@{did}> (`{did}`)", inline=True)
    e.add_field(name="New Expiry", value=f"`{expires}`",          inline=True)
    e.add_field(name="Updated By", value=str(i.user),             inline=True)
    e.set_footer(text=ts())
    await i.followup.send(embed=e, ephemeral=True)


@app_commands.command(name="setproduct",
    description="[ADMIN] Change a user's product tier.")
@app_commands.describe(user="Target user", product="New product name")
@admin_only()
async def cmd_setproduct(i: discord.Interaction, user: discord.Member, product: str):
    await i.response.defer(ephemeral=True)
    did = str(user.id)
    if not DB.execute("SELECT 1 FROM users WHERE discord_id=?", (did,)).fetchone():
        await i.followup.send(embed=err_embed("Not Registered", "That user has no license record."),
                               ephemeral=True)
        return
    DB.execute("UPDATE users SET product=? WHERE discord_id=?", (product, did))
    DB.commit()
    audit("SET_PRODUCT", actor_id=str(i.user.id), target_id=did, detail=f"product={product}")
    prod_icon = "ðŸŒ" if product == "public" else "ðŸ”’"
    e = discord.Embed(title="Product Updated",
                      description="Tier change takes effect on next loader launch.",
                      color=discord.Color.blurple())
    e.add_field(name="User",        value=f"<@{did}> (`{did}`)",      inline=True)
    e.add_field(name="New Product", value=f"{prod_icon} `{product}`", inline=True)
    e.add_field(name="Updated By",  value=str(i.user),                inline=True)
    e.set_footer(text=ts())
    await i.followup.send(embed=e, ephemeral=True)


@app_commands.command(name="grantresets",
    description="[ADMIN] Give a user extra HWID reset uses.")
@app_commands.describe(user="Target user", count="Adjust counter (negative = grant more)")
@admin_only()
async def cmd_grantresets(i: discord.Interaction, user: discord.Member, count: int = -1):
    await i.response.defer(ephemeral=True)
    did = str(user.id)
    row = DB.execute("SELECT hwid_resets FROM users WHERE discord_id=?", (did,)).fetchone()
    if not row:
        await i.followup.send(embed=err_embed("Not Registered", "That user has no license record."),
                               ephemeral=True)
        return
    old_val = row["hwid_resets"]
    new_val = max(0, old_val + count)
    DB.execute("UPDATE users SET hwid_resets=? WHERE discord_id=?", (new_val, did))
    DB.commit()
    audit("GRANT_RESETS", actor_id=str(i.user.id), target_id=did,
          detail=f"delta={count} new_val={new_val}")
    slots_left = max(0, CONFIG["max_hwid_resets"] - new_val)
    e = discord.Embed(title="HWID Resets Updated",
                      description=f"Adjusted by `{count:+d}`. User has `{slots_left}` slot(s) remaining.",
                      color=discord.Color.blurple())
    e.add_field(name="User",    value=f"<@{did}> (`{did}`)",       inline=True)
    e.add_field(name="Counter", value=f"`{old_val}` â†’ `{new_val}`", inline=True)
    e.add_field(name="Updated By", value=str(i.user), inline=True)
    e.set_footer(text=ts())
    await i.followup.send(embed=e, ephemeral=True)


@app_commands.command(name="fac",
    description="[ADMIN] Manage FAC reset authorization for a user.")
@app_commands.describe(
    action="Action to perform", user="Target user",
    reason="Reason (required for authorize)", ticket="Ticket ID (optional)",
)
@app_commands.choices(action=[
    app_commands.Choice(name="authorize (no payment)", value="authorize_free"),
    app_commands.Choice(name="authorize (paid)",       value="authorize_paid"),
    app_commands.Choice(name="reset (no payment)",     value="reset_free"),
    app_commands.Choice(name="reset (paid)",           value="reset_paid"),
    app_commands.Choice(name="revoke",                 value="revoke"),
    app_commands.Choice(name="check",                  value="check"),
])
@admin_only()
async def cmd_fac(i: discord.Interaction, action: str, user: discord.Member,
                  reason: Optional[str] = None, ticket: Optional[str] = None):
    await i.response.defer(ephemeral=True)
    did = str(user.id)
    row = DB.execute("SELECT * FROM users WHERE discord_id=?", (did,)).fetchone()
    if not row:
        await i.followup.send(embed=err_embed("Not Registered", "That user has no license record."),
                               ephemeral=True)
        return

    if action in ("authorize_free", "authorize_paid"):
        paid = action == "authorize_paid"
        if not reason:
            await i.followup.send(embed=err_embed("Reason Required",
                "A reason is required when authorizing a FAC reset."), ephemeral=True)
            return
        if row["fac_reset_auth"]:
            e = warn_embed("Already Authorized",
                f"<@{did}> already has an active FAC auth. Revoke it first.")
            e.add_field(name="FAC Auth Key", value=f"`{row['fac_auth_key']}`", inline=False)
            await i.followup.send(embed=e, ephemeral=True)
            return
        DB.execute("UPDATE users SET fac_reset_auth=1 WHERE discord_id=?", (did,))
        DB.commit()
        audit("FAC_AUTH_GRANTED", actor_id=str(i.user.id), target_id=did,
              detail=f"paid={paid} reason={reason}" + (f" ticket={ticket}" if ticket else ""))

        role_assigned = False
        if paid:
            fac_role = i.guild.get_role(CONFIG["fac_paid_role_id"])
            if fac_role:
                try:
                    await user.add_roles(fac_role, reason=f"FAC paid â€” {i.user}")
                    role_assigned = True
                except Exception:
                    pass

        e = ok_embed(
            "FAC Reset Authorized",
            "Payment confirmed." if paid else "Ticket approved â€” no payment required.",
        )
        e.add_field(name="User",          value=f"<@{did}> (`{did}`)", inline=False)
        e.add_field(name="Auth Type",     value="Paid" if paid else "Free", inline=True)
        e.add_field(name="Authorized By", value=str(i.user), inline=True)
        if ticket:
            e.add_field(name="Ticket", value=ticket, inline=True)
        e.add_field(name="Reason",       value=reason, inline=False)
        e.add_field(name="FAC Auth Key", value=f"`{row['fac_auth_key']}`", inline=True)
        if paid:
            e.add_field(name="Role", value="Assigned" if role_assigned else "Failed", inline=True)
        e.set_footer(text=ts())
        await i.followup.send(embed=e, ephemeral=True)
        await BOT.log_embed(e)
        try:
            dm_e = ok_embed("FAC Reset Approved",
                "Your HWID reset has been approved. Present your auth key when prompted.")
            dm_e.add_field(name="FAC Auth Key", value=f"`{row['fac_auth_key']}`", inline=False)
            await user.send(embed=dm_e)
        except Exception:
            pass

    elif action in ("reset_free", "reset_paid"):
        paid = action == "reset_paid"
        DB.execute("UPDATE users SET hwid=NULL, hwid_resets=hwid_resets+1 WHERE discord_id=?", (did,))
        DB.commit()
        audit("HWID_RESET_FAC", actor_id=str(i.user.id), target_id=did,
              detail=f"paid={paid}" + (f" reason={reason}" if reason else ""))

        role_assigned = False
        if paid:
            hwid_role = i.guild.get_role(CONFIG["hwid_paid_role_id"])
            if hwid_role:
                try:
                    await user.add_roles(hwid_role, reason=f"HWID reset paid â€” {i.user}")
                    role_assigned = True
                except Exception:
                    pass

        e = ok_embed(
            "HWID Reset Approved",
            "HWID cleared. User can bind a new machine on next launch.",
        )
        e.add_field(name="User",       value=f"<@{did}> (`{did}`)", inline=False)
        e.add_field(name="Reset Type", value="Paid" if paid else "Free", inline=True)
        e.add_field(name="Reset By",   value=str(i.user), inline=True)
        if paid:
            e.add_field(name="Role", value="Assigned" if role_assigned else "Failed", inline=True)
        e.set_footer(text=ts())
        await i.followup.send(embed=e, ephemeral=True)
        await BOT.log_embed(e)
        try:
            dm_e = ok_embed("HWID Reset Approved",
                "Your HWID reset has been approved. Launch the loader to bind your new machine.")
            await user.send(embed=dm_e)
        except Exception:
            pass

    elif action == "revoke":
        if not row["fac_reset_auth"]:
            await i.followup.send(embed=warn_embed("Not Authorized",
                f"<@{did}> does not have an active FAC auth."), ephemeral=True)
            return
        DB.execute("UPDATE users SET fac_reset_auth=0 WHERE discord_id=?", (did,))
        DB.commit()
        audit("FAC_AUTH_REVOKED", actor_id=str(i.user.id), target_id=did,
              detail=reason or "No reason given")
        e = warn_embed("FAC Authorization Revoked",
                       "User can no longer perform a FAC-authorized hardware reset.")
        e.add_field(name="User",       value=f"<@{did}> (`{did}`)",  inline=True)
        e.add_field(name="Reason",     value=reason or "No reason",  inline=True)
        e.add_field(name="Revoked By", value=str(i.user),            inline=True)
        e.set_footer(text=ts())
        await i.followup.send(embed=e, ephemeral=True)
        await BOT.log_embed(e)

    else:  # check
        authorized = bool(row["fac_reset_auth"])
        e = discord.Embed(title="FAC Reset Status",
                          description=f"<@{did}> (`{did}`)",
                          color=discord.Color.green() if authorized else discord.Color.red())
        e.add_field(name="FAC Status", value=f"{'âœ…' if authorized else 'âŒ'} {'Authorized' if authorized else 'Not Authorized'}", inline=True)
        e.add_field(name="FAC Auth Key", value=f"`{row['fac_auth_key']}`" if row["fac_auth_key"] else "N/A", inline=True)
        e.set_footer(text=ts())
        await i.followup.send(embed=e, ephemeral=True)


@app_commands.command(name="listaccounts", description="[ADMIN] Browse registered accounts.")
@app_commands.describe(status="Filter: active, banned, revoked",
                       product="Filter by product", limit="Results to show (max 25)")
@admin_only()
async def cmd_listusers(i: discord.Interaction,
                        status: Optional[str] = None,
                        product: Optional[str] = None,
                        limit: app_commands.Range[int, 1, 25] = 15):
    await i.response.defer(ephemeral=True)
    q = "SELECT * FROM users WHERE 1=1"
    p = []
    if status:
        q += " AND status=?"; p.append(status)
    if product:
        q += " AND product=?"; p.append(product)
    q += " ORDER BY registered_at DESC LIMIT ?"; p.append(limit)
    rows = DB.execute(q, p).fetchall()
    if not rows:
        await i.followup.send(embed=err_embed("No Users Found", "No users match that filter."),
                               ephemeral=True)
        return
    lines = []
    for r in rows:
        s = effective_status(r)
        lines.append(f"{status_emoji(s)} `{r['discord_id']}` â€” {r['product']} â€” expires {fmt_dt(r['expires_at'])}")
    desc = "\n".join(lines)
    e = discord.Embed(title="Registered Users", description=desc, color=discord.Color.blurple())
    e.set_footer(text=f"{len(rows)} result(s) â€” {ts()}")
    await i.followup.send(embed=e, ephemeral=True)


@app_commands.command(name="listkeys", description="[ADMIN] Browse unclaimed keys in the pool.")
@app_commands.describe(product="Filter by product", limit="Max results (1-50)")
@admin_only()
async def cmd_listkeys(i: discord.Interaction,
                       product: Optional[str] = None,
                       limit: app_commands.Range[int, 1, 50] = 20):
    await i.response.defer(ephemeral=True)
    q = "SELECT * FROM key_pool WHERE claimed=0"
    p = []
    if product:
        q += " AND product=?"; p.append(product)
    q += " ORDER BY created_at DESC LIMIT ?"; p.append(limit)
    rows = DB.execute(q, p).fetchall()
    if not rows:
        await i.followup.send(embed=warn_embed("No Unclaimed Keys", "The key pool is empty."),
                               ephemeral=True)
        return
    lines = []
    for r in rows:
        vis_icon = "ðŸŒ" if r["visibility"] == "public" else "ðŸ”’"
        lines.append(f"{vis_icon} `{r['key']}` â€” {r['product']} â€” expires {fmt_dt(r['expires_at'])}")
    e = discord.Embed(title="Key Pool", description="\n".join(lines), color=discord.Color.blurple())
    e.set_footer(text=f"{len(rows)} unclaimed key(s) â€” {ts()}")
    await i.followup.send(embed=e, ephemeral=True)


@app_commands.command(name="deletekey", description="[ADMIN] Delete an unclaimed key from the pool.")
@app_commands.describe(key="The key to delete")
@admin_only()
async def cmd_deletekey(i: discord.Interaction, key: str):
    await i.response.defer(ephemeral=True)
    cur = DB.execute("DELETE FROM key_pool WHERE key=? AND claimed=0", (key.strip().upper(),))
    DB.commit()
    if cur.rowcount == 0:
        await i.followup.send(embed=err_embed("Not Found", "Key not found or already claimed."),
                               ephemeral=True)
        return
    audit("DELETE_KEY", actor_id=str(i.user.id), detail=f"key={key[:20]}")
    e = discord.Embed(title="Key Deleted", color=discord.Color.red())
    e.add_field(name="Key",        value=f"`{key.strip().upper()}`", inline=False)
    e.add_field(name="Deleted By", value=str(i.user), inline=True)
    e.set_footer(text=ts())
    await i.followup.send(embed=e, ephemeral=True)


@app_commands.command(name="auditlog",
    description="[ADMIN] View audit log with optional filters.")
@app_commands.describe(limit="Entries to show (max 25)", user="Filter by Discord ID or @mention",
                       action="Filter by action keyword e.g. BAN")
@admin_only()
async def cmd_auditlog(i: discord.Interaction,
                       limit: app_commands.Range[int, 1, 25] = 15,
                       user: Optional[str] = None,
                       action: Optional[str] = None):
    await i.response.defer(ephemeral=True)
    q = "SELECT * FROM audit_log WHERE 1=1"
    p = []
    if user:
        clean = user.strip().lstrip("<@!").rstrip(">")
        q += " AND (actor_id=? OR target_id=?)"; p += [clean, clean]
    if action:
        q += " AND action LIKE ?"; p.append(f"%{action.upper()}%")
    q += " ORDER BY id DESC LIMIT ?"; p.append(limit)
    rows = DB.execute(q, p).fetchall()
    if not rows:
        await i.followup.send(embed=err_embed("No Entries", "No audit entries match that filter."),
                               ephemeral=True)
        return
    lines = []
    for r in rows:
        stamp = r["timestamp"][:16].replace("T", " ")
        actor = r["actor_id"] or "-"
        detail = f" | {r['detail'][:40]}" if r["detail"] else ""
        lines.append(f"[{stamp}] {r['action']} | {actor}{detail}")
    desc = "```\n" + "\n".join(lines) + "\n```"
    e = discord.Embed(title="Audit Log", description=desc, color=discord.Color.dark_gray())
    e.set_footer(text=f"{len(rows)} entries â€” {ts()}")
    await i.followup.send(embed=e, ephemeral=True)


@app_commands.command(name="stats", description="[ADMIN] Full system stats.")
@admin_only()
async def cmd_stats(i: discord.Interaction):
    await i.response.defer(ephemeral=True)
    total   = DB.execute("SELECT COUNT(*) FROM users").fetchone()[0]
    active  = DB.execute("SELECT COUNT(*) FROM users WHERE status='active'").fetchone()[0]
    banned  = DB.execute("SELECT COUNT(*) FROM users WHERE status='banned'").fetchone()[0]
    revoked = DB.execute("SELECT COUNT(*) FROM users WHERE status='revoked'").fetchone()[0]
    unclaim = DB.execute("SELECT COUNT(*) FROM key_pool WHERE claimed=0").fetchone()[0]
    claimed = DB.execute("SELECT COUNT(*) FROM key_pool WHERE claimed=1").fetchone()[0]
    hwbans  = DB.execute("SELECT COUNT(*) FROM hwid_bans").fetchone()[0]
    today   = datetime.now(timezone.utc).strftime("%Y-%m-%d")
    logins_today = DB.execute(
        "SELECT COUNT(*) FROM audit_log WHERE action='AUTH_OK' AND timestamp LIKE ?",
        (today + "%",)
    ).fetchone()[0]
    regs_today = DB.execute(
        "SELECT COUNT(*) FROM audit_log WHERE action='REGISTER_SUCCESS' AND timestamp LIKE ?",
        (today + "%",)
    ).fetchone()[0]
    events_today = DB.execute(
        "SELECT COUNT(*) FROM event_log WHERE timestamp LIKE ?", (today + "%",)
    ).fetchone()[0]
    e = discord.Embed(title="System Overview", color=discord.Color.blurple())
    e.add_field(name="Total Users",   value=str(total),         inline=True)
    e.add_field(name="Active",        value=str(active),        inline=True)
    e.add_field(name="Banned",        value=str(banned),        inline=True)
    e.add_field(name="Revoked",       value=str(revoked),       inline=True)
    e.add_field(name="Unclaimed Keys",value=str(unclaim),       inline=True)
    e.add_field(name="Claimed Keys",  value=str(claimed),       inline=True)
    e.add_field(name="HWID/IP Bans",  value=str(hwbans),        inline=True)
    e.add_field(name="Logins Today",  value=str(logins_today),  inline=True)
    e.add_field(name="Registrations Today", value=str(regs_today), inline=True)
    e.add_field(name="Events Today",  value=str(events_today),  inline=True)
    e.set_footer(text=ts())
    await i.followup.send(embed=e, ephemeral=True)


@app_commands.command(name="announce",
    description="[ADMIN] Send a styled embed announcement to any channel.")
@app_commands.describe(channel="Target channel", title="Announcement title",
                       message="Body (use \\n for new lines)",
                       color="Hex accent color e.g. 00ff88")
@admin_only()
async def cmd_announce(i: discord.Interaction, channel: discord.TextChannel,
                       title: str, message: str, color: Optional[str] = "00ff88"):
    await i.response.defer(ephemeral=True)
    try:
        dc = discord.Color(int(color.lstrip("#"), 16))
    except Exception:
        dc = discord.Color.green()
    ann = discord.Embed(title=title, description=message.replace("\\n", "\n"), color=dc)
    ann.set_footer(text=i.guild.name)
    await channel.send(embed=ann)
    audit("ANNOUNCE", actor_id=str(i.user.id), detail=f"channel={channel.id} title={title[:50]}")
    e = ok_embed("Announcement Sent", f"Posted to {channel.mention}.")
    e.add_field(name="Title",   value=title,            inline=True)
    e.add_field(name="Channel", value=channel.mention,  inline=True)
    e.add_field(name="Sent By", value=str(i.user),      inline=True)
    e.set_footer(text=ts())
    await i.followup.send(embed=e, ephemeral=True)


@app_commands.command(name="purgeexpired",
    description="[ADMIN] Revoke all expired licenses and strip roles now.")
@admin_only()
async def cmd_purgeexpired(i: discord.Interaction):
    await i.response.defer(ephemeral=True)
    rows = DB.execute(
        "SELECT * FROM users WHERE status='active' AND expires_at IS NOT NULL"
    ).fetchall()
    count = 0
    for row in rows:
        if is_expired(row):
            DB.execute(
                "UPDATE users SET status='revoked', ban_reason='Manual purge: expired' WHERE discord_id=?",
                (row["discord_id"],)
            )
            count += 1
            try:
                m = await i.guild.fetch_member(int(row["discord_id"]))
                vr = i.guild.get_role(CONFIG["verified_role_id"])
                if vr and vr in m.roles:
                    await m.remove_roles(vr, reason="License expired")
            except Exception:
                pass
    DB.commit()
    audit("PURGE_EXPIRED", actor_id=str(i.user.id), detail=f"revoked {count}")
    e = warn_embed("Purge Complete", f"`{count}` expired record(s) revoked and roles stripped.")
    e.add_field(name="Revoked", value=str(count), inline=True)
    e.add_field(name="Run By",  value=str(i.user), inline=True)
    e.set_footer(text=ts())
    await i.followup.send(embed=e, ephemeral=True)


@app_commands.command(name="wipeuser",
    description="[ADMIN] Completely wipe a user's registration (frees their key).")
@app_commands.describe(user="Target user", confirm="Type CONFIRM to proceed")
@admin_only()
async def cmd_wipeuser(i: discord.Interaction, user: discord.Member, confirm: str = ""):
    await i.response.defer(ephemeral=True)
    if confirm != "CONFIRM":
        await i.followup.send(embed=err_embed("Confirmation Required",
            "Pass `confirm: CONFIRM` to wipe. This cannot be undone."), ephemeral=True)
        return
    did = str(user.id)
    row = DB.execute("SELECT key FROM users WHERE discord_id=?", (did,)).fetchone()
    if not row:
        await i.followup.send(embed=err_embed("Not Registered", "That user has no record."),
                               ephemeral=True)
        return
    DB.execute("DELETE FROM users WHERE discord_id=?", (did,))
    DB.execute("UPDATE key_pool SET claimed=0 WHERE key=?", (row["key"],))
    DB.commit()
    try:
        vr = i.guild.get_role(CONFIG["verified_role_id"])
        if vr and vr in user.roles:
            await user.remove_roles(vr, reason="KeyLock wipe")
    except Exception:
        pass
    audit("WIPE_USER", actor_id=str(i.user.id), target_id=did)
    e = discord.Embed(title="User Wiped",
                      description="All registration data removed. Key returned to pool.",
                      color=discord.Color.dark_red())
    e.add_field(name="User",     value=f"<@{did}> (`{did}`)", inline=True)
    e.add_field(name="Wiped By", value=str(i.user),            inline=True)
    e.set_footer(text=ts())
    await i.followup.send(embed=e, ephemeral=True)
    await BOT.log_embed(e)


@app_commands.command(name="seed",
    description="[ADMIN] Create a test user record for any Discord user.")
@app_commands.describe(user="Target user", product="Product tier",
                       duration="Lifetime, 1month, etc.",
                       fake_hwid="Raw HWID string to bind",
                       fake_ip="IP to record as last known")
@app_commands.autocomplete(duration=autocomplete_duration, product=autocomplete_product)
@admin_only()
async def cmd_seed(i: discord.Interaction,
                   user: discord.Member,
                   product: str = "private",
                   duration: str = "lifetime",
                   fake_hwid: Optional[str] = None,
                   fake_ip: Optional[str] = "127.0.0.1"):
    await i.response.defer(ephemeral=True)
    did = str(user.id)
    if DB.execute("SELECT key FROM users WHERE discord_id=?", (did,)).fetchone():
        await i.followup.send(embed=warn_embed("Already Registered",
            f"<@{did}> already has a license. Use `/wipeuser` to reset first."), ephemeral=True)
        return

    prod = product.lower().strip()
    dur_key = duration.lower().replace(" ", "")
    if dur_key not in DURATION_PRESETS:
        opts = ", ".join(f"`{k}`" for k in DURATION_PRESETS)
        await i.followup.send(embed=err_embed("Bad Duration", f"Choose one: {opts}"), ephemeral=True)
        return

    delta = DURATION_PRESETS[dur_key]
    exp_iso = None
    expires_label = "Lifetime"
    if delta is not None:
        exp_dt = datetime.now(timezone.utc) + delta
        exp_iso = exp_dt.isoformat()
        expires_label = exp_dt.strftime("%Y-%m-%d")

    k = gen_key(CONFIG["key_prefix"])
    ip = fake_ip or "127.0.0.1"
    hwid_raw = fake_hwid or f"SEED_HWID_{did}"
    hwid_hash = hash_hwid(hwid_raw)
    fac_key = gen_fac_key()

    DB.execute(
        "INSERT OR IGNORE INTO key_pool (key,product,visibility,created_at,expires_at,created_by,notes) VALUES (?,?,?,?,?,?,?)",
        (k, prod, prod, now_iso(), exp_iso, str(i.user.id), "Seeded test record")
    )
    DB.execute("UPDATE key_pool SET claimed=1 WHERE key=?", (k,))
    DB.execute(
        "INSERT INTO users (discord_id,key,hwid,product,status,registered_at,expires_at,ip_last,last_seen,fac_auth_key) "
        "VALUES (?,?,?,?,?,?,?,?,?,?)",
        (did, k, hwid_hash, prod, "active", now_iso(), exp_iso, ip, now_iso(), fac_key)
    )
    DB.execute(
        "INSERT INTO login_log (discord_id,hwid,ip,timestamp,product,status) VALUES (?,?,?,?,?,?)",
        (did, hwid_hash, ip, now_iso(), prod, "ok")
    )
    DB.commit()

    try:
        vr = i.guild.get_role(CONFIG["verified_role_id"])
        if vr:
            await user.add_roles(vr, reason="KeyLock seed")
    except Exception:
        pass

    audit("SEED_USER", actor_id=str(i.user.id), target_id=did,
          detail=f"product={prod} duration={dur_key}")

    prod_icon = PRODUCT_ICONS.get(prod, "ðŸ”‘")
    e = ok_embed("Test Record Seeded",
                 f"<@{did}> is now fully registered. All commands and simulations will work.")
    e.add_field(name="Product",     value=f"{prod_icon} `{prod}`", inline=True)
    e.add_field(name="Expires",     value=f"`{expires_label}`",    inline=True)
    e.add_field(name="Seeded By",   value=str(i.user),             inline=True)
    e.add_field(name="License Key", value=f"`{k}`",                inline=False)
    e.add_field(name="HWID Bound",  value=f"`{hwid_raw}`",         inline=True)
    e.add_field(name="FAC Auth Key",value=f"`{fac_key}`",          inline=True)
    e.set_footer(text=ts())
    await i.followup.send(embed=e, ephemeral=True)
    await BOT.log_embed(e)


@app_commands.command(name="invite", description="[ADMIN] Get the bot invite URL.")
@admin_only()
async def cmd_invite(i: discord.Interaction):
    await i.response.defer(ephemeral=True)
    perms = discord.Permissions(
        send_messages=True, embed_links=True,
        manage_roles=True, read_messages=True,
        use_application_commands=True,
    )
    url = discord.utils.oauth_url(BOT.user.id, permissions=perms)
    e = ok_embed("Bot Invite", "Use this link to add the bot to another server.")
    e.add_field(name="Invite Link", value=url, inline=False)
    await i.followup.send(embed=e, ephemeral=True)


# â"€â"€â"€ LOADER WEBHOOK EMBEDS â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€

async def _wh_login_success(discord_id: str, ip: str, hwid_hash: str, product: str,
                             expires_at: str, session_num: int, failed_total: int,
                             ip_changed: bool, prev_ip=None,
                             system_info: dict = None):
    si = system_info or {}
    e = discord.Embed(
        title="Loader Login",
        description="\u26a0\ufe0f IP changed since last session." if ip_changed else "Successful authentication.",
        color=discord.Color.orange() if ip_changed else discord.Color.green(),
    )
    e.add_field(name="Discord ID",      value=f"<@{discord_id}> (`{discord_id}`)", inline=False)
    e.add_field(name="Product",         value=f"`{product}`",             inline=True)
    e.add_field(name="IP",              value=f"`{ip}`",                  inline=True)
    e.add_field(name="HWID",            value=f"`{hwid_hash[:20]}`",      inline=True)
    if si.get("os"):
        e.add_field(name="OS Build",    value=f"`{si['os']}`",            inline=True)
    if si.get("pc_user"):
        e.add_field(name="PC Username", value=f"`{si['pc_user']}`",       inline=True)
    e.add_field(name="Expires",         value=fmt_dt(expires_at),         inline=True)
    e.add_field(name="Session #",       value=str(session_num),           inline=True)
    e.add_field(name="Failed Attempts", value=str(failed_total),          inline=True)
    if ip_changed:
        e.add_field(name="IP Change", value=f"`{prev_ip}` \u2192 `{ip}`", inline=False)
    e.set_footer(text=ts())
    await BOT.loader_log_embed(e)


async def _wh_no_key(key_attempted: str, hwid_hash: str, ip: str,
                     system_info: dict = None):
    """Webhook: someone tried to auth with a key not in the DB."""
    si = system_info or {}
    e = discord.Embed(
        title="ðŸ”‘ Login — No Key Found",
        description="Auth attempted with a key that is not registered in the database.",
        color=discord.Color.red(),
    )
    e.add_field(name="Key Attempted", value=f"`{key_attempted[:20]}…`", inline=False)
    e.add_field(name="IP",            value=f"`{ip}`",                             inline=True)
    e.add_field(name="HWID",          value=f"`{hwid_hash[:20]}`",                 inline=True)
    if si.get("os"):
        e.add_field(name="OS Build",    value=f"`{si['os']}`",      inline=True)
    if si.get("pc_user"):
        e.add_field(name="PC Username", value=f"`{si['pc_user']}`", inline=True)
    e.set_footer(text=ts())
    await BOT.loader_log_embed(e)

async def _wh_hwid_mismatch(discord_id: str, ip: str, stored_hash: str,
                             attempt_hash: str, product: str, attempts: int,
                             system_info: dict = None):
    si = system_info or {}
    e = discord.Embed(
        title="✏️ HWID Mismatch",
        description="Auth blocked — hardware ID does not match the registered device.",
        color=discord.Color.red(),
    )
    e.add_field(name="Discord ID",       value=f"<@{discord_id}> (`{discord_id}`)", inline=False)
    e.add_field(name="Product",          value=f"`{product}`",          inline=True)
    e.add_field(name="IP",               value=f"`{ip}`",               inline=True)
    e.add_field(name="HWID",             value=f"`{attempt_hash[:20]}`", inline=True)
    if si.get("os"):
        e.add_field(name="OS Build",    value=f"`{si['os']}`",      inline=True)
    if si.get("pc_user"):
        e.add_field(name="PC Username", value=f"`{si['pc_user']}`", inline=True)
    e.add_field(name="Mismatch Attempts", value=str(attempts), inline=True)
    e.add_field(name="Registered HWID",   value=f"`{stored_hash[:20]}`", inline=True)
    e.set_footer(text=ts())
    await BOT.loader_log_embed(e)

async def _wh_hwid_banned(discord_id: str, ip: str, hwid_hash: str,
                           system_info: dict = None):
    si = system_info or {}
    e = discord.Embed(
        title="🔴 Banned HWID",
        description="Auth blocked — hardware ID is on the ban list.",
        color=discord.Color.dark_red(),
    )
    e.add_field(name="Discord ID", value=f"<@{discord_id}> (`{discord_id}`)", inline=False)
    e.add_field(name="IP",         value=f"`{ip}`",               inline=True)
    e.add_field(name="HWID",       value=f"`{hwid_hash[:20]}`",   inline=True)
    if si.get("os"):
        e.add_field(name="OS Build",    value=f"`{si['os']}`",      inline=True)
    if si.get("pc_user"):
        e.add_field(name="PC Username", value=f"`{si['pc_user']}`", inline=True)
    e.set_footer(text=ts())
    await BOT.loader_log_embed(e)

async def _wh_ip_banned(discord_id: str, ip: str,
                         system_info: dict = None):
    si = system_info or {}
    e = discord.Embed(
        title="🔴 Banned IP",
        description="Auth blocked — IP address is on the ban list.",
        color=discord.Color.dark_red(),
    )
    e.add_field(name="Discord ID", value=f"<@{discord_id}> (`{discord_id}`)" if discord_id and discord_id != "?" else f"`{discord_id}`", inline=False)
    e.add_field(name="IP",         value=f"`{ip}`", inline=True)
    if si.get("os"):
        e.add_field(name="OS Build",    value=f"`{si['os']}`",      inline=True)
    if si.get("pc_user"):
        e.add_field(name="PC Username", value=f"`{si['pc_user']}`", inline=True)
    e.set_footer(text=ts())
    await BOT.loader_log_embed(e)

async def _wh_status_blocked(discord_id: str, ip: str, hwid_hash: str,
                              status: str, product: str,
                              system_info: dict = None):
    si = system_info or {}
    colors = {"banned": discord.Color.red(), "revoked": discord.Color.orange(),
              "expired": discord.Color.greyple()}
    e = discord.Embed(
        title=f"🚫 Account {status.upper()}",
        description=f"Auth blocked — account is {status}.",
        color=colors.get(status, discord.Color.red()),
    )
    e.add_field(name="Discord ID", value=f"<@{discord_id}> (`{discord_id}`)", inline=False)
    e.add_field(name="Product",    value=f"`{product}`",        inline=True)
    e.add_field(name="Status",     value=f"`{status}`",         inline=True)
    e.add_field(name="IP",         value=f"`{ip}`",             inline=True)
    e.add_field(name="HWID",       value=f"`{hwid_hash[:20]}`", inline=True)
    if si.get("os"):
        e.add_field(name="OS Build",    value=f"`{si['os']}`",      inline=True)
    if si.get("pc_user"):
        e.add_field(name="PC Username", value=f"`{si['pc_user']}`", inline=True)
    e.set_footer(text=ts())
    await BOT.loader_log_embed(e)


async def _wh_event(event_type: str, discord_id: str, ip: str, product: str,
                    hwid: str, note: str = None, system_info: dict = None):
    si = system_info or {}
    _TITLES = {
        "destruct":    ("🔥 Destruct",      discord.Color.dark_red(),  "User triggered a full wipe and self-delete."),
        "inject":      ("💉 Inject",         discord.Color.blue(),      "Cheat DLL injected into game process."),
        "cheat_start": ("✅ Cheat Started",  discord.Color.green(),     "Cheat module loaded and running."),
        "inject_fail": ("❌ Inject Failed",  discord.Color.red(),       "DLL injection failed — see note for error."),
        "logout":      ("🚪 Logout",         discord.Color.greyple(),   "Session ended / loader closed normally."),
    }
    title, color, desc = _TITLES.get(event_type.lower(),
        (f"⚡ Event: {event_type.upper()}", discord.Color.og_blurple(), "Loader lifecycle event."))
    e = discord.Embed(title=title, description=desc, color=color)
    e.add_field(name="Discord ID",
                value=f"<@{discord_id}> (`{discord_id}`)" if discord_id and discord_id != "?" else f"`{discord_id}`",
                inline=False)
    e.add_field(name="Product", value=f"`{product}`", inline=True)
    e.add_field(name="IP",      value=f"`{ip}`",      inline=True)
    if hwid:
        e.add_field(name="HWID", value=f"`{hwid[:20]}`", inline=True)
    if si.get("os"):
        e.add_field(name="OS Build",    value=f"`{si['os']}`",      inline=True)
    if si.get("pc_user"):
        e.add_field(name="PC Username", value=f"`{si['pc_user']}`", inline=True)
    if note:
        e.add_field(name="Note", value=f"`{note}`", inline=False)
    e.set_footer(text=ts())
    await BOT.loader_log_embed(e)


# â"€â"€â"€ AUTH API (HTTP) â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€

class AuthHandler(BaseHTTPRequestHandler):
    """
    Endpoints:
      POST /auth          â€” key-based auth
      POST /auth/register â€” first-time registration (discord_id + key + hwid)
      POST /event         â€” loader lifecycle events
      GET  /verify        â€” legacy discord_id-based auth
      GET  /health        â€” healthcheck
    """

    def log_message(self, fmt, *args):
        log.info("API " + fmt % args)

    # â"€â"€ routing â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€

    def do_GET(self):
        parsed = urlparse(self.path)
        if parsed.path == "/health":
            self._out(200, {"status": "ok"})
        elif parsed.path == "/verify":
            self._handle_verify(parsed)
        else:
            self._out(404, {"error": "not_found"})

    def do_POST(self):
        parsed = urlparse(self.path)
        body = self._read_body()
        if body is None:
            return
        if parsed.path == "/auth":
            self._handle_auth(body)
        elif parsed.path == "/auth/register":
            self._handle_register(body)
        elif parsed.path == "/event":
            self._handle_event(body)
        else:
            self._out(404, {"error": "not_found"})

    # â"€â"€ POST /auth â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€

    def _handle_auth(self, body: dict):
        """
        Key-based authentication used by auth_client.py.
        Body: { key, hwid, api_key, ip, system }
        """
        # Validate internal API key if set
        expected = CONFIG["internal_api_key"]
        if expected and body.get("api_key", "") != expected:
            self._out(401, {"ok": False, "error": "invalid_api_key"})
            return

        key        = str(body.get("key",        "")).strip().upper()
        discord_id = str(body.get("discord_id", "")).strip()
        hwid       = hash_hwid(str(body.get("hwid", "")).strip())
        ip         = str(body.get("ip",   self.client_address[0])).strip()
        system_info = body.get("system", {})

        if not hwid or not (key or discord_id):
            self._out(400, {"ok": False, "error": "missing_fields"})
            return

        # IP ban check
        ip_ban_key = f"IP:{ip}"
        if DB.execute("SELECT 1 FROM hwid_bans WHERE hwid=?", (ip_ban_key,)).fetchone():
            audit("AUTH_IP_BANNED", ip=ip, detail=f"key={key[:20]}")
            asyncio.run_coroutine_threadsafe(
                _wh_ip_banned(key or discord_id, ip, system_info),
                BOT.loop
            )
            DB.execute(
                "INSERT INTO login_log (discord_id,hwid,ip,timestamp,product,status) VALUES (?,?,?,?,?,?)",
                ("?", hwid, ip, now_iso(), None, "ip_banned")
            )
            DB.commit()
            self._out(403, {"ok": False, "error": "ip_banned"})
            return

        # HWID ban check (before we even know the user)
        if DB.execute("SELECT 1 FROM hwid_bans WHERE hwid=?", (hwid,)).fetchone():
            audit("AUTH_HWID_BANNED_NOUSER", ip=ip, detail=f"key={key[:20]}")
            self._out(403, {"ok": False, "error": "hwid_banned"})
            return

        # Look up user: by discord_id (new flow) or by key (legacy)
        if discord_id:
            row = DB.execute("SELECT * FROM users WHERE discord_id=?", (discord_id,)).fetchone()
        else:
            row = DB.execute("SELECT * FROM users WHERE key=?", (key,)).fetchone()
        if not row:
            audit("AUTH_INVALID_KEY", ip=ip, detail=f"discord_id={discord_id} key={key[:20]}")
            DB.execute(
                "INSERT INTO login_log (discord_id,hwid,ip,timestamp,product,status) VALUES (?,?,?,?,?,?)",
                (discord_id or "?", hwid, ip, now_iso(), None, "invalid_key")
            )
            DB.commit()
            if BOT and BOT.loop:
                asyncio.run_coroutine_threadsafe(
                    _wh_no_key(key or discord_id, hwid, ip, system_info), BOT.loop
                )
            self._out(401, {"ok": False, "error": "invalid_key"})
            return

        did = row["discord_id"]

        # HWID ban for this user's stored hwid
        if row["hwid"] and DB.execute(
            "SELECT 1 FROM hwid_bans WHERE hwid=?", (row["hwid"],)
        ).fetchone():
            audit("AUTH_HWID_BANNED", target_id=did, ip=ip)
            if BOT and BOT.loop:
                asyncio.run_coroutine_threadsafe(
                    _wh_hwid_banned(did, ip, row["hwid"], system_info), BOT.loop
                )
            self._out(403, {"ok": False, "error": "hwid_banned"})
            return

        # Status check
        s = effective_status(row)
        if s in ("banned", "revoked", "expired"):
            audit(f"AUTH_{s.upper()}", target_id=did, ip=ip)
            DB.execute(
                "INSERT INTO login_log (discord_id,hwid,ip,timestamp,product,status) VALUES (?,?,?,?,?,?)",
                (did, hwid, ip, now_iso(), row["product"], s)
            )
            DB.commit()
            if BOT and BOT.loop:
                asyncio.run_coroutine_threadsafe(
                    _wh_status_blocked(did, ip, hwid, s, row["product"], system_info), BOT.loop
                )
            self._out(403, {"ok": False, "error": s})
            return

        # HWID check / binding
        hwid_bound = False
        if row["hwid"] is None:
            # First auth â€” bind HWID
            DB.execute("UPDATE users SET hwid=? WHERE discord_id=?", (hwid, did))
            hwid_bound = True
        elif row["hwid"] != hwid:
            attempts = DB.execute(
                "SELECT COUNT(*) FROM login_log WHERE discord_id=? AND status='hwid_mismatch'",
                (did,)
            ).fetchone()[0]
            audit("AUTH_HWID_MISMATCH", target_id=did, ip=ip)
            DB.execute(
                "INSERT INTO login_log (discord_id,hwid,ip,timestamp,product,status) VALUES (?,?,?,?,?,?)",
                (did, hwid, ip, now_iso(), row["product"], "hwid_mismatch")
            )
            DB.commit()
            if BOT and BOT.loop:
                asyncio.run_coroutine_threadsafe(
                    _wh_hwid_mismatch(did, ip, row["hwid"], hwid, row["product"], attempts + 1, system_info),
                    BOT.loop
                )
            self._out(403, {"ok": False, "error": "hwid_mismatch"})
            return

        # â"€â"€ Success â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€
        DB.execute(
            "UPDATE users SET last_seen=?, ip_last=? WHERE discord_id=?",
            (now_iso(), ip, did)
        )
        if hwid_bound:
            DB.execute("UPDATE users SET hwid=? WHERE discord_id=?", (hwid, did))
        DB.commit()

        DB.execute(
            "INSERT INTO login_log (discord_id,hwid,ip,timestamp,product,status) "
            "VALUES (?,?,?,?,?,?)",
            (did, hwid, ip, now_iso(), row["product"], "ok")
        )
        DB.commit()
        audit("AUTH_OK", target_id=did, ip=ip, detail=f"product={row['product']}")

        if BOT and BOT.loop:
            prev_ip      = row["ip_last"]
            ip_changed   = bool(prev_ip and prev_ip != ip)
            session_num  = DB.execute(
                "SELECT COUNT(*) FROM login_log WHERE discord_id=? AND status='ok'", (did,)
            ).fetchone()[0]
            failed_total = DB.execute(
                "SELECT COUNT(*) FROM login_log WHERE discord_id=? AND status!='ok'", (did,)
            ).fetchone()[0]
            asyncio.run_coroutine_threadsafe(
                _wh_login_success(did, ip, hwid, row["product"],
                                  row["expires_at"] or "",
                                  session_num, failed_total,
                                  ip_changed, prev_ip,
                                  system_info),
                BOT.loop
            )

        self._out(200, {
            "ok":        True,
            "discord_id": did,
            "key":       row["key"],
            "product":   row["product"],
            "status":    "active",
            "hwid_bound": hwid_bound,
            "expires_at": row["expires_at"],
        })

    # -- POST /auth/register -------------------------------------------------------

    def _handle_register(self, body: dict):
        """HTTP registration: {discord_id, key, hwid} -> claims key from pool."""
        discord_id = str(body.get("discord_id", "")).strip()
        key        = str(body.get("key",        "")).strip().upper()
        hwid       = str(body.get("hwid",       "")).strip()

        if not discord_id or not key or not hwid:
            self._out(400, {"ok": False, "error": "missing_fields"})
            return

        if DB.execute("SELECT 1 FROM users WHERE discord_id=?", (discord_id,)).fetchone():
            self._out(409, {"ok": False, "error": "already_registered"})
            return

        pool = DB.execute(
            "SELECT * FROM key_pool WHERE key=? AND claimed=0", (key,)
        ).fetchone()
        if not pool:
            taken = DB.execute("SELECT 1 FROM users WHERE key=?", (key,)).fetchone()
            if taken:
                self._out(409, {"ok": False, "error": "key_taken"})
            else:
                self._out(404, {"ok": False, "error": "key_not_found"})
            return

        hwid_hash = hash_hwid(hwid)
        if DB.execute("SELECT 1 FROM hwid_bans WHERE hwid=?", (hwid_hash,)).fetchone():
            self._out(403, {"ok": False, "error": "hwid_banned"})
            return

        fac_key = gen_fac_key()
        DB.execute(
            "INSERT INTO users "
            "(discord_id,key,hwid,product,status,registered_at,expires_at,fac_auth_key) "
            "VALUES (?,?,?,?,?,?,?,?)",
            (discord_id, key, hwid_hash, pool["product"], "active",
             now_iso(), pool["expires_at"], fac_key),
        )
        DB.execute("UPDATE key_pool SET claimed=1 WHERE key=?", (key,))
        DB.commit()
        audit("REGISTER_HTTP", actor_id=discord_id, detail=f"key={key[:20]}")

        self._out(200, {
            "ok":        True,
            "product":   pool["product"],
            "expires_at": pool["expires_at"] or "",
        })

    # â"€â"€ POST /event â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€

    def _handle_event(self, body: dict):
        """Loader lifecycle events: inject, destruct, inject_fail, etc."""
        expected = CONFIG["internal_api_key"]
        if expected and body.get("api_key", "") != expected:
            self._out(401, {"ok": False, "error": "invalid_api_key"})
            return

        key        = str(body.get("key", "")).strip().upper()
        hwid       = str(body.get("hwid", "")).strip()
        event_type = str(body.get("event_type", "")).strip().lower()
        ip         = str(body.get("ip", self.client_address[0])).strip()
        note       = str(body.get("note", ""))[:500] or None
        system_info = body.get("system", {})

        if not event_type:
            self._out(400, {"ok": False, "error": "missing_fields"})
            return

        # Resolve user by key (optional â€” event still stored even without key)
        did = "?"
        product = "unknown"
        if key:
            row = DB.execute("SELECT discord_id, product FROM users WHERE key=?",
                             (key,)).fetchone()
            if row:
                did = row["discord_id"]
                product = row["product"]
        # Fallback: key was discord_id (new login flow stores discord_id as token)
        if did == "?" and key:
            row2 = DB.execute("SELECT discord_id, product FROM users WHERE discord_id=?",
                              (key,)).fetchone()
            if row2:
                did = row2["discord_id"]
                product = row2["product"]

        DB.execute(
            "INSERT INTO event_log "
            "(discord_id,key,event_type,ip,hwid,product,note,system_info,timestamp) "
            "VALUES (?,?,?,?,?,?,?,?,?)",
            (did, key or None, event_type, ip, hwid or None,
             product, note, json.dumps(system_info) if system_info else None, now_iso())
        )
        DB.commit()

        if BOT and BOT.loop:
            asyncio.run_coroutine_threadsafe(
                _wh_event(event_type, did, ip, product, hwid, note, system_info), BOT.loop
            )

        self._out(200, {"ok": True})

    # â"€â"€ GET /verify (legacy) â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€

    def _handle_verify(self, parsed):
        """Legacy endpoint â€” discord_id-based auth kept for backwards compat."""
        qs   = parse_qs(parsed.query)
        did  = qs.get("discord_id", [None])[0]
        hwid = qs.get("hwid", [None])[0]

        if not did:
            self._out(400, {"error": "missing discord_id"})
            return

        row = DB.execute("SELECT * FROM users WHERE discord_id=?", (did,)).fetchone()
        if not row:
            self._out(404, {"verified": False, "reason": "not_registered"})
            return

        s = effective_status(row)
        if s != "active":
            self._out(200, {"verified": False, "reason": s})
            return

        if hwid and row["hwid"] and row["hwid"] != hwid:
            self._out(200, {"verified": False, "reason": "hwid_mismatch"})
            return

        self._out(200, {
            "verified":   True,
            "discord_id": did,
            "product":    row["product"],
            "expires_at": row["expires_at"],
        })

    # â"€â"€ helpers â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€

    def _read_body(self) -> Optional[dict]:
        try:
            length = int(self.headers.get("Content-Length", 0))
            raw    = self.rfile.read(length)
            return json.loads(raw)
        except Exception as ex:
            self._out(400, {"error": "bad_json", "detail": str(ex)})
            return None

    def _out(self, code: int, data: dict):
        body = json.dumps(data).encode()
        self.send_response(code)
        self.send_header("Content-Type",   "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


# â"€â"€â"€ COMMANDS LIST â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€

ALL_COMMANDS = [
    cmd_register, cmd_mystatus,
    cmd_keygen, cmd_lookup, cmd_ban, cmd_unban, cmd_revoke, cmd_addnote,
    cmd_resethwid, cmd_hwid, cmd_extend, cmd_setproduct, cmd_grantresets,
    cmd_fac, cmd_listusers, cmd_listkeys, cmd_deletekey, cmd_auditlog,
    cmd_stats, cmd_announce, cmd_purgeexpired, cmd_wipeuser, cmd_seed, cmd_invite,
]


# â"€â"€â"€ ENTRY POINT â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€â"€

def main():
    global DB, BOT

    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    )

    global DB
    db_path = CONFIG["db_path"]
    DB = init_db(db_path)

    BOT = KeyLock()
    for cmd in ALL_COMMANDS:
        BOT.tree.add_command(cmd)

    # Start HTTP server on a daemon thread (threaded so external scanners can't block the loader)
    class _ThreadedHTTPServer(ThreadingMixIn, HTTPServer):
        daemon_threads = True

    port = CONFIG["api_port"]
    server = _ThreadedHTTPServer(("0.0.0.0", port), AuthHandler)
    t = threading.Thread(target=server.serve_forever, daemon=True)
    t.start()
    log.info("HTTP API listening on port %d", port)
    log.info("  POST /auth          â€” key-based loader auth")
    log.info("  POST /auth/register â€” first-time key registration")
    log.info("  POST /event         â€” loader lifecycle events")
    log.info("  GET  /verify        â€” legacy discord_id auth")
    log.info("  GET  /health        â€” healthcheck")

    BOT.run(CONFIG["token"], log_handler=None)


if __name__ == "__main__":
    main()
