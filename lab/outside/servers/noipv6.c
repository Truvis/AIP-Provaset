/* For programs that do not start on a machine without IPv6, such as
 * ippeveprinter. A socket for IPv6 becomes one for IPv4 on the loopback
 * address and a free port. Nothing that the program says changes.
 *     cc -shared -fPIC -o noipv6.so noipv6.c -ldl
 */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <dlfcn.h>
#include <netinet/in.h>
#include <string.h>
#include <sys/socket.h>

int socket(int domain, int type, int protocol)
{
	int (*real)(int, int, int) = dlsym(RTLD_NEXT, "socket");
	return real(domain == AF_INET6 ? AF_INET : domain, type, protocol);
}

int bind(int fd, const struct sockaddr *addr, socklen_t len)
{
	int (*real)(int, const struct sockaddr *, socklen_t) = dlsym(RTLD_NEXT, "bind");
	if (addr->sa_family == AF_INET6) {
		struct sockaddr_in v4 = {.sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
		return real(fd, (struct sockaddr *)&v4, sizeof v4);
	}
	return real(fd, addr, len);
}
