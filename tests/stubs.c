// nfqws.c is not linked into the unit tests: it owns main() and struct params, and every test
// file provides params itself. These are the other globals nfqws.c defines that the rest of the
// tree references.
#include <signal.h>
#include <stdbool.h>
#include "nfqws.h"

volatile sig_atomic_t bQuit = false;
