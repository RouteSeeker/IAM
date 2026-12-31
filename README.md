# IAM Home Lab: one company, one login at a time

This is my home lab for learning Identity and Access Management (IAM). In short: who someone is, how they prove it, and what they're allowed to open.

I didn't want to install tools just to tick them off, so the lab follows a story. **Rseeker** is a small company in Nairobi that has grown to 77 people, with nothing but Active Directory to manage them. In the story, "we" are its ICT team. Every time something goes wrong we add the tool that fixes it, and each day builds on the one before.

> **This is a home lab.** The company, its staff and its problems are made up. What I build is real, and it all runs in virtual machines on my own laptop.

## The story

| Day | What happens to us | What we add | Guide |
|---|---|---|---|
| 0 | We're 77 people in seven departments, with one list of who they are | Active Directory | [Read it](journal/00.The%20Company%20and%20the%20Plan.md) |
| 1 | We look after every account by hand, and it's too many | midPoint | [Read it](journal/01.Install%20midPoint%20with%20Docker.md) |
| 2 | Our new tool doesn't know a single person yet | midPoint reads AD | [Read it](journal/02.midPoint%20reads%20Active%20Directory.md) |
| 3 | Every new app gives us another password | Keycloak, single sign-on | [Read it](journal/03.One%20Login%20with%20Keycloak.md) |
| 4 | One stolen password could now open everything | Phone codes (MFA) | [Read it](journal/04.A%20Second%20Key%20on%20Your%20Phone.md) |
| 5 | HR hires someone and tells us too late | HorillaHR | Coming |
| 6 | Someone leaves, and someone else is hacked | A kill switch | Coming |
| 7 | People change jobs and keep their old access | Joiner, mover, leaver | Coming |

I've built all of this once already, in December 2026. Now I'm starting again from an empty machine with only my own guides, because that's the quickest way to find out if they work. When I've repeated a day and taken the screenshots, its guide appears here.

**Next chapters (planned, not built yet):** contractors and guests, access requests and tickets, access reviews, admin access with Guacamole, backups, monitoring, Microsoft Entra ID for hybrid workers, Okta, and identities for AI agents.

## How it fits together after Day 7

```mermaid
flowchart LR
    HR["HorillaHR<br/>who works here"] --> MP["midPoint<br/>who gets what"]
    MP --> AD["Active Directory<br/>accounts and groups"]
    AD --> KC["Keycloak<br/>one login, phone codes"]
    KC --> APPS["The apps"]
```

HR types a new person in once. midPoint then makes the account and puts it in the right groups, and those groups decide which apps Keycloak lets them into. When someone leaves, HR archives them and their access is switched off the same way.

## What this repository contains

- `journal/`: one full guide per day
- `assets/screenshots/`: the screenshots, one folder per day
- `files/`: the scripts and settings files the guides use

The folders fill up as I publish each day.

The steps in a guide are split into **Do this**, **Why?** and **Check it**. Near the end you'll find the problems I ran into with their fixes, and a short quiz.

## What I used

| Tool | Version | Its job |
|---|---|---|
| Windows Server | 2019 (free evaluation) | Active Directory and DNS |
| Ubuntu Server | 22.04 | Runs the apps in Docker |
| midPoint | 4.11.1 | Decides who gets which access |
| Keycloak | 26.8.2 | One login for all apps |
| HorillaHR | 2.5.0 | The HR system |
| PostgreSQL | 17 | The database behind the apps |

It all fits on a laptop with 16 GB of RAM and VMware Workstation Pro.

## Credits

The company in Active Directory (departments, groups and made-up staff) was first created with [Set-DummyAD](https://github.com/BOAScripts/Set-DummyAD) by BottelAlexis, shared under the MIT licence.

## Before you copy anything

- You can use my names and addresses, or choose your own. Day 0 has a table for that, and the files work with both.
- There are no passwords in this repository. Where a guide needs one, you choose your own.
- Some shortcuts are fine in a lab and wrong in a real company, such as plain HTTP. Keep the lab on your home network and off the internet.

## Why I'm doing this

I come from networking, and I'm learning IAM by building it. If I can't write a step down so that a beginner can follow it, I haven't understood it yet. These guides are also where I look things up later. If they help you build the same lab, even better.

Corrections and suggestions are welcome.
