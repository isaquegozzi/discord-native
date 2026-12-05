#!/usr/bin/env python3
"""Offline Rust/egui overlay preview images, without accessing live accounts.

Starts only this task's own Xvfb display and subprocess. Uses deterministic
--preview-chat fixtures and ImageMagick; leaves main/native windows untouched.
"""
from __future__ import annotations

import json
import os
from pathlib import Path
import subprocess
import sys
import time


def command(argv: list[str], env: dict[str, str], timeout: int = 20) -> str:
    return subprocess.check_output(argv, env=env, timeout=timeout, text=True).strip()


def main(binary: Path, destination: Path) -> None:
    if not binary.is_file():
        raise RuntimeError('missing compiled native binary')
    destination.mkdir(parents=True, exist_ok=True)
    display = ':147'
    if Path('/tmp/.X11-unix/X147').exists():
        raise RuntimeError('X147 occupied; will not attach to someone else\'s display')
    env = os.environ.copy()
    for name in ('WAYLAND_DISPLAY', 'WAYLAND_SOCKET'):
        env.pop(name, None)
    env.update(DISPLAY=display, XDG_SESSION_TYPE='x11', GDK_BACKEND='x11',
               WINIT_UNIX_BACKEND='x11', WINIT_X11_SCALE_FACTOR='1',
               LIBGL_ALWAYS_SOFTWARE='1')
    server = subprocess.Popen(['Xvfb', display, '-screen', '0', '1280x900x24', '-nolisten', 'tcp'],
                              stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    measurements = []
    try:
        for _ in range(35):
            if Path('/tmp/.X11-unix/X147').exists():
                break
            time.sleep(.1)
        else:
            raise RuntimeError('private Xvfb not ready')

        for scene in ('composer-menu', 'audio-devices', 'account-settings'):
            app = subprocess.Popen([str(binary), '--preview-chat', scene,
                                    '--preview-size', '1100x760'], env=env,
                                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            try:
                window = None
                for _ in range(65):
                    if app.poll() is not None:
                        raise RuntimeError(f'Native exited while capturing {scene}: {app.returncode}')
                    try:
                        windows = command(['xdotool', 'search', '--onlyvisible', '--pid', str(app.pid)], env).splitlines()
                        if windows:
                            window = windows[-1]
                            break
                    except subprocess.CalledProcessError:
                        pass
                    time.sleep(.07)
                if not window:
                    raise RuntimeError(f'cannot see offline {scene} window')
                # All screenshots are whole X11 application windows. Nothing is
                # read from the real browser, live Discord or user's desktop.
                files = []
                for index in range(5):
                    outfile = destination / f'{scene}-{index:02}.png'
                    if outfile.exists():
                        raise RuntimeError(f'will not overwrite existing capture {outfile}')
                    command(['import', '-window', window, str(outfile)], env)
                    files.append(outfile)
                    time.sleep(.065)
                command(['magick', '-delay', '9', '-loop', '0', *(str(file) for file in files),
                         str(destination / f'{scene}.gif')], env, 30)
                measurements.append({'scene': scene, 'files': [p.name for p in files],
                                     'gif': f'{scene}.gif', 'source': 'native/offline/synthetic'})
            finally:
                if app.poll() is None:
                    app.terminate()
                    try:
                        app.wait(timeout=5)
                    except subprocess.TimeoutExpired:
                        app.kill()
                        app.wait()

        # Comparison is labeled for the three Native states, and is never
        # presented as a replacement for a real Discord reference screenshot.
        command(['magick', 'montage', '-font', 'Adwaita-Sans', '-pointsize', '14',
                 '-background', '#24252a', '-fill', '#eeeeee',
                 '-label', 'Native: menu', str(destination / 'composer-menu-04.png'),
                 '-label', 'Native: submenu', str(destination / 'audio-devices-04.png'),
                 '-label', 'Native: configuracoes', str(destination / 'account-settings-04.png'),
                 '-tile', '3x1', '-geometry', '530x400+8+16',
                 str(destination / 'native-overlays-contact-sheet.png')], env, 30)
        (destination / 'capture.json').write_text(json.dumps({
            'real_account': False, 'mode': 'offline preview',
            'window_size': [1100, 760], 'scenes': measurements,
            'timing': 'Captures include screenshot overhead: no 60 FPS claim'
        }, indent=2) + '\n')
    finally:
        server.terminate()
        try:
            server.wait(timeout=5)
        except subprocess.TimeoutExpired:
            server.kill()
            server.wait()


if __name__ == '__main__':
    if len(sys.argv) != 3:
        raise SystemExit('usage: capture-overlay-motion.py BINARY OUTPUT_DIR')
    main(Path(sys.argv[1]).resolve(), Path(sys.argv[2]).resolve())
