---
title: "Why I'm Moving from SOC to Offensive Security"
date: 2026-08-11 18:00:00 +0530
categories: [Career, Security]
tags: [soc, offensive-security, career]
---

I spent the early part of my college career on learning to watch. Reading logs, tuning detection, chasing alerts to the point where I could tell a false positive from something worth waking up for. That work taught me more than any certification did. But somewhere along the way I realized I wanted to be on the other side of the alert — the one generating the signal, not just triaging it.

This post is about why I'm making that shift, and what I've learned that makes me think it's the right one.

## Defense taught me how attackers actually get caught

The best thing a SOC background gives you isn't tooling knowledge. It's an instinct for what's noisy and what isn't. When you've stared at enough telemetry, you start to understand which actions light up a dashboard and which ones slip past. That's not trivia — it's the exact mental model a good offensive operator needs.

My research reinforced this. I built a hybrid hardware-software honeypot on a Raspberry Pi 5, pairing Cowrie SSH logs with power and temperature sensor telemetry, then trained XGBoost, LSTM, and Random Forest models to classify five categories of IoT attacks. Sitting on the defensive side of that project — deciding what a compromise *looks like* in the data — is what made me curious about the offensive side. What would I do to stay under that threshold? What would I try if I wanted those classifiers to miss me?

That question is the whole reason I'm pivoting.

## Detection and offense are the same skill, pointed in opposite directions

People treat red and blue as opposing camps. In practice they're the same discipline. A detection engineer asks "what evidence does this technique leave behind?" An operator asks "what technique leaves the least evidence?" You cannot answer either question well without being able to answer both.

I'd rather build that muscle from both ends than pick a lane early and stay narrow.

## What I'm doing about it

Talk is cheap, so here's the concrete plan I'm working through:

- Building depth on the offensive side through hands-on labs — PortSwigger's Web Security Academy for web, and box practice for network and AD trade craft.
- Turning what I learn into writing. Every technique I understand well enough to attack, I want to be able to explain how to detect. This blog is where that goes.
- Keeping one foot in detection. My honeypot research and detection-engineering work aren't things I'm walking away from — they're the foundation that makes the offensive work make sense.

## Where this blog goes from here

This is post one, so it's a statement of intent more than a technical write up. What follows will be more concrete: lab notes, detection breakdowns, and the occasional "here's how this attack works, and here's exactly what it leaves behind."

If you're making a similar move — or you're on the blue side wondering what the red side actually thinks about your detection — this is the trail. Follow along...
