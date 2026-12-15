<h1 align="center">
    <img src=".github/img/simple_map.png" alt="Example output map of script"/>
    <br/>
    🌐 Traceroute Map
</h1>

See the paths all your packets took as your browse the internet at a leisurely pace.
In addition to the ip addresses, we make use of traceroute to iteratively discover how this packet was (likely) routed
from you to said server (or vice-versa, depending on how you look at it).

We use make use of https://geolocation-db.com/ to get latitude and longitude of IP addresses.
These are cached locally so we don't have to keep looking up the same locations.

## Setup

Everything comes from [Devbox](https://www.jetify.com/devbox): Python 3.15 and uv are pinned in `devbox.json` /
`devbox.lock`, and the Python packages are pinned exactly in `pyproject.toml` / `uv.lock` and installed only into
`./.venv`. uv never downloads a Python, keeps its cache in `.devbox/uv-cache` and ignores user site-packages.
Do not run `pip` or a global `python`.

    devbox run map                          # sniff for 60 seconds, then draw the map (first run installs .venv)
    devbox run map --duration 120 --mode dark
    devbox shell                            # a shell with python/uv on the PATH, if you prefer

Sniffing and traceroute need raw sockets, so `devbox run map` runs the script with `sudo`. The logs and the cache it
writes are then owned by root.

## Usage

You can invoke the script with the following arguments:

    usage: traceroute_map.py [-h] [-p PROJECTION] [-t TIMEOUT] [-d DURATION]
                             [-l LOG_LEVEL] [-m MODE] [--display-name] [--clean]

    Map traces

    options:
      -h, --help            show this help message and exit
      -p, --projection PROJECTION
                            type of map projection
      -t, --timeout TIMEOUT
                            traceroute timeout
      -d, --duration DURATION
                            amount of seconds to track traffic
      -l, --log-level LOG_LEVEL
                            log level, one of: 'debug', 'info', 'warning',
                            'error', 'critical'
      -m, --mode MODE       display mode, one of: 'light', 'dark'
      --display-name        display names of traces
      --clean               clear cache of ip latitudes and longitudes and look
                            them up again

## Output

Aside from the graphical overview, we also output a `*.log` file with all the IP addresses and their geographical
locations in latitude and longitude format.

Note that all IP's for which we cannot find a location are discarded.

## Dependencies

Makes use of [`scapy`](https://scapy.net/) to sniff packets and trace their routes, and [`plotly`](https://plotly.com/python/)
to draw the map; see `pyproject.toml` for the exact versions.

- `devbox run add -- <package>` adds a package with an exact pin, and updates `pyproject.toml` and `uv.lock`.
- `devbox run upgrade -- [package]` upgrades one package, or all of them, in `uv.lock`.
- `devbox run check-lock` fails if `uv.lock` is out of date with `pyproject.toml`.
- `devbox run audit` fails if a locked package has a known vulnerability, as `cargo audit` does. The `Audit` workflow
  runs it when the dependencies change, and every week.

Commit `devbox.lock`, `pyproject.toml` and `uv.lock`.
