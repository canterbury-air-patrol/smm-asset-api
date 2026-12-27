# Search Management Map Asset API

A C library for accessing the asset side of the API for [Search Management Map](https://github.com/canterbury-air-patrol/search-management-map)

## Getting started
### Prerequisites

 * [libcurl](https://curl.haxx.se)
 * [libtidy](http://html-tidy.org)
 * [Jansson](http://www.digip.org/jansson/)

### Fetching and building

```
git clone https://github.com/canterbury-air-patrol/smm-asset-api.git
cd smm-asset-api
./autogen.sh
./configure --prefix=/usr
make
make install
```

### Using

Link your program against -lsmmasset or use pkg-config with the installed smm-asset.pc.

### Reporting a position with a device token

In SMM, issue an asset-scoped token with write access. A tracker can leave
read and admin access disabled. Its owner needs recording rights, and SMM
only stores positions while the asset has an active mission assignment.
An unassigned asset can receive a successful `Continue` response without
a position being saved.

Pass the raw secret without the `Bearer` prefix. The connection copies it
and authenticates on the first request. Use the final HTTPS base URL.
Token connections never follow redirects or attempt session login. Plain
HTTP is available only on 127.0.0.1 for local tests.

```c
#include <smm-asset.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

int main(void)
{
    smm_connection conn = smm_asset_connect_token("https://smm.example.org",
                                                  getenv("SMM_TOKEN"));
    if (smm_asset_connection_get_state(conn) != SMM_CONNECTION_NEW)
    {
        char reason[256];
        smm_connection_get_last_error(conn, reason, sizeof(reason));
        fprintf(stderr, "Cannot connect: %s\n",
                conn ? reason : "SMM_TOKEN is not set, or out of memory");
        smm_connection_close(conn);
        return 1;
    }

    smm_token_info grant;
    int result = 1;
    if (smm_connection_get_token_info(conn, &grant) &&
        strcmp(grant.scope_type, "asset") == 0 && grant.can_write)
    {
        smm_asset asset = smm_asset_from_id(conn, grant.asset_id);
        if (asset && smm_asset_report_position(asset, -43.5, 172.6, 35, 270, 3))
            result = 0;
        smm_asset_destroy(asset);
    }
    smm_connection_close(conn);
    return result;
}
```

If the asset ID is already configured, skip inspection and call
`smm_asset_from_id()` directly. This creates a local handle without a name
or type. Listing assets requires read access and only returns owned assets.
Inspection uses `GET /tokens/current/` and works with write-only tokens.
The grant includes resource IDs, permissions and an ISO 8601 expiry string.
An empty expiry means the token has no expiry.

Check the last error on the handle used for the failed operation.
`SMM_ERROR_AUTH` (401) means the credential was rejected.
`SMM_ERROR_PERMISSION` (403) means the operation was refused. Check the
grant, owner permissions and assignment before retrying. To rotate a
credential, create and verify a new connection and recreate the handles
that use it. Existing assets and searches retain their original connection.

For search operations, grant read and write access. Accept the search
before requesting waypoints. Asset-scoped access to `GET /search/{id}/`
requires an SMM server that allows the conducting asset to read that search.
Older versions may refuse the request even after acceptance.

### Username and password
```c
#include <smm-asset.h>
#include <stdio.h>
#include <string.h>

int main(int argc, char *argv[])
{
	smm_assets assets = NULL;
	size_t assets_count = 0;
	smm_asset asset = NULL;

	smm_connection conn = smm_asset_connect ("http://localhost/", "asset", "assetpassword");
	if (conn == NULL)
	{
		return 1;
	}

	if (smm_asset_get_assets (conn, &assets, &assets_count))
	{
		for (size_t i = 0; i < assets_count; i++)
		{
			if (strcmp (smm_asset_name (assets[i]), "my-asset") == 0)
			{
				asset = assets[i];
			}
		}
	}
	if (asset != NULL)
	{
		/* Report this assets position as 43 deg South, 172 deg East, 35 meters high, heading west, 3d fix */ 
		smm_asset_report_position (asset, -43, 172, 35, 270, 3);

		/* You can also get a search to conduct. A declined acceptance
		 * (another asset may have taken the search first) is retried with a
		 * fresh lookup, bounded so that a persistent decline cannot loop
		 * forever. */
		smm_search search = NULL;
		for (int attempt = 0; attempt < 3; attempt++)
		{
			search = smm_asset_get_search (asset, -43, 172);
			if (search == NULL)
			{
				if (smm_asset_get_last_error (asset, NULL, 0) == SMM_ERROR_NONE)
				{
					/* No suitable search right now; try again later */
				}
				else
				{
					/* The lookup failed (network/server error) */
				}
				break;
			}
			if (smm_search_accept (search))
			{
				break;
			}
			/* The server declined this search; discard it and ask again */
			smm_search_destroy (search);
			search = NULL;
		}

		if (search != NULL)
		{
			/* All the waypoints for the search are accessible with */
			smm_waypoints waypoints;
			size_t waypoints_count;
			if (smm_search_get_waypoints (search, &waypoints, &waypoints_count))
			{
				/* Iterate them the same as assets, then free with */
				smm_waypoints_free (waypoints, waypoints_count);
			}
			/* Once the search is completed then */
			smm_search_complete (search);
			smm_search_destroy (search);
		}
	}

	smm_asset_free_assets (assets, assets_count);
	smm_connection_close (conn);

	return 0;
}
```

## Testing device tokens

Run `make check` for the local suite. For live tests, use a token-capable
SMM image and a disposable test credential. The Compose tester shares the
server's network namespace to reach it over loopback.

```sh
export SMM_IMAGE=canterburyairpatrol/search-management-map:latest
export SMM_TEST_TOKEN="smm_$(openssl rand -hex 32)"
docker compose -f tests/docker-compose.yml up -d smm db
./tests/provision.sh
docker compose -f tests/docker-compose.yml run --build --rm tester
unset SMM_TEST_TOKEN
```

Set `SMM_IMAGE` to a local token-enabled build if needed. Leave
`SMM_TEST_TOKEN` unset to run only the session integration workflow on
older images. The token test checks grant inspection, denied listing,
position reporting and the returned command.

## Authors
See the list of [contributors](https://github.com/canterbury-air-patrol/smm-asset-api/contributors).

## License
This project is licensed under GNU LGPLv2.1 see the [LICENSE.md](LICENSE.md) file for details.
