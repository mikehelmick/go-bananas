TEST-ONLY PRIVATE KEYS. Do not use them for anything else.

This FILESYSTEM key root was written by go-bananas v1.1.5 itself: one call to
CreateSigningKey(ctx, "realm", "signer") and two to CreateKeyVersion, using keys
generated for this fixture. TestFilesystemReadsV11Key checks that later releases
list, sign with and rotate it. Do not edit or regenerate it with newer code.
