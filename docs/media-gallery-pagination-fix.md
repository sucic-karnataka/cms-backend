# Media gallery pagination fix

## Problem

Media uploads were successfully written to R2 and their public URLs worked, but
some objects were absent from the admin portal.

The Worker listed at most 200 R2 objects per request and returned a cursor when
more objects existed. The old admin portal ignored that cursor, so it displayed
only the first lexicographically ordered batch.

## Backend change

In `cloudflare-media-worker/index.js`, keep cursor support and increase the
metadata batch size:

```js
const listed = await env.MEDIA_BUCKET.list({
  prefix,
  cursor,
  limit: 1000,
  include: ['customMetadata'],
});
```

The response must continue to expose:

```js
{
  objects,
  truncated: listed.truncated,
  cursor: listed.truncated ? listed.cursor : null,
}
```

Increasing the limit reduces Worker and R2 list requests for ordinary gallery
loads. It is not a replacement for cursor handling: the client must keep
requesting pages until `truncated` is false.

## Required admin portal change

Apply the corresponding admin portal fix:

1. Follow every `/media` cursor and merge all metadata.
2. Sort the complete collection by upload time, newest first.
3. Paginate the filtered collection on the client at 20 items per page.
4. Render only the current page so later image files load on demand.

The reference portal implementation is commit `bc2c11e` in the `admin-portal`
repository. See its matching guide:

`admin-portal/docs/media-gallery-pagination-fix.md`

## Deployment

From `cloudflare-media-worker`:

```sh
npx wrangler deploy
```

Confirm the deployment output shows the expected D1 database, R2 bucket, public
URL, and production admin origin bindings.

## Local CORS testing

The Worker allows origins listed by `ADMIN_URL` and the optional `DEV_ORIGIN`.
For a temporary Vite test:

```toml
DEV_ORIGIN = "http://localhost:5173"
```

Deploy, test, then restore the production configuration and deploy again:

```toml
# DEV_ORIGIN = "http://localhost:5173"
```

The scheme, hostname, and port must match the browser origin exactly.

Example preflight:

```sh
curl -i -X OPTIONS \
  -H "Origin: http://localhost:5173" \
  -H "Access-Control-Request-Method: GET" \
  -H "Access-Control-Request-Headers: Authorization" \
  https://<media-worker>/media
```

When enabled, the response should contain:

```text
Access-Control-Allow-Origin: http://localhost:5173
```

After `DEV_ORIGIN` is removed and the Worker is redeployed, that header should
not be returned for localhost.

## End-to-end verification

1. Upload a media file.
2. Confirm the upload response is successful and its public URL loads.
3. Confirm the object exists in R2.
4. Confirm the portal loads metadata beyond the first R2 cursor.
5. Confirm the newest objects appear first.
6. Confirm the portal shows 20 items per page and page navigation works.
