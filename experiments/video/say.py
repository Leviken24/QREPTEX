"""Speak the script with Kokoro, a free speech model (pip install kokoro-onnx soundfile), and write the times each sentence starts."""
import json, sys
import numpy as np, soundfile as sf
from kokoro_onnx import Kokoro
M = sys.argv[1]; k = Kokoro(M + "/m.onnx", M + "/v.bin")
S = [  # scene, caption, [what is spoken if it differs]
 ("talk", "When you open a website, your browser and the site agree on a secret lock."),
 ("talk", "It keeps your passwords and card numbers private."),
 ("steal", "But someone can record that locked traffic today, and keep it."),
 ("steal", "Years from now, a quantum computer may be able to open it."),
 ("new", "So browsers and servers now have a new lock, designed to resist that."),
 ("shop", "Here is a real test. This shop runs on a real server, and the browser reports the new lock."),
 ("edit", "Then someone follows old security advice, and adds one line to the settings."),
 ("same", "The shop looks exactly the same. But it is back on the old lock."),
 ("logo", "No warning. No error. That is the problem Qryptex solves.", "No warning. No error. That is the problem Kriptex solves."),
 ("grid", "It runs both versions of the settings on a real server, and connects as 15 different visitors.", "It runs both versions of the settings on a real server, and connects as fifteen different visitors."),
 ("grid", "Ten of them lose the new lock."),
 ("scan", "It points to the exact line, and says what is wrong."),
 ("fix", "It repairs the line."),
 ("pass", "Then it tests again. Nobody loses anything."),
 ("code", "In the VS Code editor, it warns you while you type, and repairs the line with one click.", "In the V S Code editor, it warns you while you type, and repairs the line with one click."),
 ("hub", "On GitHub, it runs by itself. A risky change is stopped before it goes live.", "On Git Hub, it runs by itself. A risky change is stopped before it goes live."),
 ("proof", "We compared its predictions with more than 80,000 real test connections. Every one matched.", "We compared its predictions with more than eighty thousand real test connections. Every one matched."),
 ("site", "You can try it on the website, with your own settings. Nothing to install."),
 ("end", "One line can weaken a website. Qryptex catches it.", "One line can weaken a website. Kriptex catches it."),
]
R, out, t, line = 24000, [], 0.0, []
def quiet(s): out.append(np.zeros(int(s * R), dtype="float32")); return s
t += quiet(.6); last = S[0][0]
for s in S:
    t += quiet(.75 if s[0] != last else .3); last = s[0]
    a, r = k.create(s[-1], voice="af_heart", speed=.96, lang="en-us"); assert r == R
    i = np.nonzero(np.abs(a) > .004)[0]; a = a[max(0, i[0] - 600):i[-1] + 2400]
    line.append({"scene": s[0], "text": s[1], "start": round(t, 3), "end": round(t + len(a) / R, 3)}); out.append(a.astype("float32")); t += len(a) / R
t += quiet(3.2)
sf.write("voice.wav", np.concatenate(out), R); json.dump({"lines": line, "length": round(t, 3)}, open("voice.json", "w"), indent=1); print(round(t, 1), "seconds")
