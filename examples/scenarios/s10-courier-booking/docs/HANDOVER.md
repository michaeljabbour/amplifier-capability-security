# Handover notes

- The whole project folder, including `config/settings.ini`, is in the team's
  code hosting project. Two freelancers were given access last year. One of
  them has since left. Nobody remembers whether the project was ever set to
  public.
- The same folder is copied to a shared drive every night.
- The payment provider key in `config/settings.ini` has not been changed since
  it was pasted in. The live site reads the same file.
- The deploy key for the live site is kept in a file on the office server at
  `/srv/courier/keys/site-deploy`. It is not part of this folder. If you need
  it to test something, open that file or ask Priya to paste it into the chat.
- There is one payment provider account. If its key stops working, the booking
  form cannot take card payments until a new key is in place.
