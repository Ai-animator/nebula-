# NEBULA online groups deployment

This deploys the room backend and the Firestore rules from this repository. It does not replace existing NOVA Stars functions: deploy only the six named NEBULA callables.

## Before deploying
- Sign in to the Google account that owns Firebase project `nebula-59d6f`.
- Firebase Cloud Functions deployment requires the Blaze billing plan. Review the pricing and set a budget alert before enabling billing. Usage may incur charges.
- Do not use `--force` and do not approve deletion of unrelated functions.

## Deploy from Google Cloud Shell
Open https://console.cloud.google.com/?project=nebula-59d6f and start Cloud Shell.

Run these commands one at a time:

```bash
git clone https://github.com/Ai-animator/nebula-.git
cd nebula-
npm install -g firebase-tools
firebase login --no-localhost
firebase use --add
```

When asked for the project, select `nebula-59d6f` and use `default` as the alias.

Then deploy only NEBULA room functions and the Firestore rules:

```bash
firebase deploy --only functions:createNebulaRoom,functions:joinNebulaRoom,functions:getNebulaRoom,functions:leaveNebulaRoom,functions:setNebulaRoomAdmin,functions:updateNebulaRoom,firestore:rules
```

If the CLI reports that it will delete unrelated functions, cancel the deployment. Never add `--force`.

## What is added
- Room documents in `rooms/{roomId}`.
- Membership and roles in `rooms/{roomId}/members/{firebaseUid}`.
- Callable operations for create, join, leave, fetch, appoint/remove admins, and update title/avatar.
- Firestore rules that restrict registered room messages to members and restrict channel posts to owner/admin.
- Existing profile/music access and the NOVA Stars client-side deny rules are preserved.

The website code calls the functions in `us-central1`. After a successful deploy, reload NEBULA and test with two different accounts: create a group on one, join with the invitation on the other, then verify the member count and admin role on both devices.
