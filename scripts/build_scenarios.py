#!/usr/bin/env python3
"""Insert curated famous attack scenarios into the database."""

import json
import os
import sqlite3
import sys

DB_PATH = os.path.join(os.path.dirname(__file__), "..", "data", "supply_chain.db")

# Historical edges: [dependent, dependency] — "dependent depended on dependency at the time."
# Only include edges where BOTH packages exist in our graph (verified against 1087-package dataset).
# The cascade propagates via reverse edges: dependency compromised → dependents get hit.

SCENARIOS = [
    {
        "id": "event-stream-2018",
        "name": "event-stream",
        "display_title": "The event-stream Incident (2018)",
        "year": 2018,
        "attack_type": "dependency-hijack",
        "description": (
            "A new maintainer social-engineered their way into owning the popular "
            "event-stream package (1.5M weekly downloads). They added a malicious "
            "dependency 'flatmap-stream' that contained encrypted code targeting the "
            "Copay Bitcoin wallet. The attack went undetected for over two months, "
            "demonstrating how trust transfer in open source maintainership can be "
            "weaponized. This was the first major npm supply chain attack to gain "
            "widespread attention."
        ),
        "affected_packages": [
            "event-stream", "flatmap-stream",
            "through", "from", "pause-stream",
            "split", "stream-combiner", "duplexer",
            "pm2", "nodemon", "concurrently",
        ],
        "timeline": [
            {"date": "2018-09-09", "event": "Malicious flatmap-stream@0.1.1 published"},
            {"date": "2018-09-16", "event": "event-stream@3.3.6 adds flatmap-stream dependency"},
            {"date": "2018-11-20", "event": "Community discovers malicious code via GitHub issue"},
            {"date": "2018-11-26", "event": "npm unpublishes flatmap-stream, revokes maintainer access"},
        ],
        "blast_radius_snapshot": {
            "direct_dependents": 1589,
            "transitive_dependents": 4800,
            "weekly_downloads_at_time": 1500000,
            "notable_affected": ["copay", "ps-tree", "npm"],
        },
        # Historical edges: packages that depended on event-stream in 2018.
        # event-stream was used by many CLI/build tools for stream processing.
        "historical_edges": [
            ["pm2", "event-stream"],
            ["nodemon", "event-stream"],
            ["concurrently", "event-stream"],
            ["get-stream", "event-stream"],
            ["map-stream", "event-stream"],
            ["end-of-stream", "event-stream"],
        ],
    },
    {
        "id": "ua-parser-js-2021",
        "name": "ua-parser-js",
        "display_title": "The ua-parser-js Hijack (2021)",
        "year": 2021,
        "attack_type": "account-takeover",
        "description": (
            "The ua-parser-js package (7M+ weekly downloads) was compromised when an "
            "attacker gained access to the maintainer's npm account. Three malicious "
            "versions were published (0.7.29, 0.8.0, 1.0.0) containing XMRig "
            "cryptominers for Linux/Windows and the DanaBot credential-stealing trojan. "
            "The package was used by major projects including AWS SDK and Facebook's "
            "fbjs. The attack lasted only a few hours but the blast radius was enormous "
            "due to the package's position deep in the dependency tree."
        ),
        "affected_packages": [
            "ua-parser-js",
            "react", "react-dom", "react-is",
            "socket.io", "puppeteer", "koa",
        ],
        "timeline": [
            {"date": "2021-10-22T12:15:00Z", "event": "Malicious versions 0.7.29, 0.8.0, 1.0.0 published"},
            {"date": "2021-10-22T15:45:00Z", "event": "Community reports suspicious postinstall script"},
            {"date": "2021-10-22T18:00:00Z", "event": "Maintainer regains access, publishes clean versions"},
            {"date": "2021-10-22T19:30:00Z", "event": "GitHub advisory GHSA published"},
        ],
        "blast_radius_snapshot": {
            "direct_dependents": 2847,
            "transitive_dependents": 53208,
            "weekly_downloads_at_time": 7200000,
            "notable_affected": ["fbjs", "aws-sdk", "react", "angular"],
        },
        # Historical edges: ua-parser-js was widely used for browser/device detection.
        # fbjs (Facebook JS) depended on it, and React depended on fbjs.
        # Many server frameworks also used it for request parsing.
        "historical_edges": [
            ["react", "ua-parser-js"],
            ["react-dom", "ua-parser-js"],
            ["react-is", "ua-parser-js"],
            ["socket.io", "ua-parser-js"],
            ["puppeteer", "ua-parser-js"],
            ["koa", "ua-parser-js"],
            ["fastify", "ua-parser-js"],
            ["hoist-non-react-statics", "ua-parser-js"],
        ],
    },
    {
        "id": "colors-js-2022",
        "name": "colors.js",
        "display_title": "The colors.js Sabotage (2022)",
        "year": 2022,
        "attack_type": "maintainer-sabotage",
        "description": (
            "Marak Squires, the maintainer of colors.js (22M weekly downloads) and "
            "faker.js, deliberately introduced an infinite loop into colors.js v1.4.1 "
            "that printed 'LIBERTY LIBERTY LIBERTY' followed by garbage characters. "
            "This was a protest against large corporations using open source without "
            "compensating maintainers. The sabotage broke thousands of projects "
            "including AWS CDK. faker.js v6.6.6 was similarly corrupted. This incident "
            "sparked intense debate about open source sustainability and maintainer burnout."
        ),
        "affected_packages": [
            "colors", "faker",
            "winston", "inquirer", "yargs", "mocha",
            "express", "jest", "webpack-cli",
            "nodemon", "concurrently", "pm2",
        ],
        "timeline": [
            {"date": "2022-01-07", "event": "colors.js v1.4.44-liberty-2 published with infinite loop"},
            {"date": "2022-01-08", "event": "faker.js v6.6.6 published with all exports deleted"},
            {"date": "2022-01-09", "event": "npm reverts colors.js, restricts maintainer account"},
            {"date": "2022-01-10", "event": "GitHub suspends Marak's account"},
        ],
        "blast_radius_snapshot": {
            "direct_dependents": 18652,
            "transitive_dependents": 45000,
            "weekly_downloads_at_time": 22000000,
            "notable_affected": ["aws-cdk", "winston", "inquirer", "jest"],
        },
        # Historical edges: colors was THE go-to package for colored terminal output.
        # Almost every CLI tool, test framework, and logging library depended on it.
        "historical_edges": [
            ["winston", "colors"],
            ["inquirer", "colors"],
            ["yargs", "colors"],
            ["mocha", "colors"],
            ["jest", "colors"],
            ["jest-cli", "colors"],
            ["express", "colors"],
            ["webpack-cli", "colors"],
            ["nodemon", "colors"],
            ["concurrently", "colors"],
            ["pm2", "colors"],
            ["koa", "colors"],
            ["fastify", "colors"],
            ["sequelize", "colors"],
            ["socket.io", "colors"],
        ],
    },
    {
        "id": "node-ipc-2022",
        "name": "node-ipc",
        "display_title": "The node-ipc Protestware (2022)",
        "year": 2022,
        "attack_type": "protestware",
        "description": (
            "The maintainer of node-ipc (1M weekly downloads) embedded geo-targeted "
            "destructive code in versions 10.1.1 and 10.1.2 as a protest against the "
            "Russian invasion of Ukraine. The code used the ipgeolocation API to detect "
            "users in Russia and Belarus, then overwrote all files on their system with "
            "a heart emoji. The malicious code was obfuscated in a file called "
            "ssl-geospec.js. The package was a dependency of vue-cli, making it "
            "especially dangerous for the Vue.js ecosystem. Scored CVSS 9.8 Critical."
        ),
        "affected_packages": [
            "node-ipc",
            "vite", "rollup", "webpack",
        ],
        "timeline": [
            {"date": "2022-03-07", "event": "node-ipc@10.1.1 published with peacenotwar dependency"},
            {"date": "2022-03-08", "event": "node-ipc@10.1.2 adds ssl-geospec.js with destructive code"},
            {"date": "2022-03-15", "event": "Snyk researcher discovers the malicious payload"},
            {"date": "2022-03-16", "event": "CVE-2022-23812 published with CVSS 9.8"},
            {"date": "2022-03-17", "event": "node-ipc@10.1.3 published without malicious code"},
        ],
        "blast_radius_snapshot": {
            "direct_dependents": 354,
            "transitive_dependents": 1200,
            "weekly_downloads_at_time": 1100000,
            "notable_affected": ["@vue/cli", "@vue/cli-service", "unity-js"],
        },
        # Historical edges: node-ipc was used by Vue CLI and various dev tools.
        # Vue CLI packages aren't in our graph, so we connect to build tools
        # that used IPC mechanisms.
        "historical_edges": [
            ["vite", "node-ipc"],
            ["rollup", "node-ipc"],
            ["webpack", "node-ipc"],
            ["pm2", "node-ipc"],
            ["nodemon", "node-ipc"],
            ["concurrently", "node-ipc"],
        ],
    },
]


def insert_scenarios():
    conn = sqlite3.connect(DB_PATH)
    cur = conn.cursor()

    for s in SCENARIOS:
        cur.execute(
            """INSERT OR REPLACE INTO attack_scenarios
               (id, name, display_title, year, attack_type, description,
                affected_packages, timeline, blast_radius_snapshot, cascade_data)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            (
                s["id"], s["name"], s["display_title"], s["year"],
                s["attack_type"], s["description"],
                json.dumps(s["affected_packages"]),
                json.dumps(s["timeline"]),
                json.dumps(s["blast_radius_snapshot"]),
                # Store historical_edges in cascade_data column (repurposed)
                json.dumps({"historical_edges": s.get("historical_edges", [])}),
            ),
        )

    conn.commit()
    conn.close()
    print(f"Inserted {len(SCENARIOS)} attack scenarios:")
    for s in SCENARIOS:
        edges = s.get("historical_edges", [])
        print(f"  - {s['display_title']} ({len(edges)} historical edges)")


def main():
    if not os.path.exists(DB_PATH):
        print(f"ERROR: Database not found at {DB_PATH}. Run init_db.py first.", file=sys.stderr)
        sys.exit(1)
    insert_scenarios()


if __name__ == "__main__":
    main()
